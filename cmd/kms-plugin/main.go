// Command kms-plugin is the KMS v2 plugin of the API server of one node. It serves the k8s.io/kms gRPC API on a unix socket and
// forwards each call to kmsd on the Mac over TLS 1.3 with the kubelet client certificate. It keeps no key and no unwrapped data key:
// kmsd holds the KEK, and a data key lives in memory for the length of one call.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	kmsapi "k8s.io/kms/apis/v2"
	"k8s.io/kms/pkg/service"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
)

const (
	defaultConfig = "/etc/kubernetes/kms/plugin.json"
	defaultSocket = "/var/run/kmsplugin/kms.sock"
	defaultPKI    = "/var/lib/kubelet/pki"
	currentCert   = "kubelet-client-current.pem"

	// The API server gives a KMS call 3 s (K1). Each limit of a call to kmsd stays below it.
	dialTimeout      = 800 * time.Millisecond
	handshakeTimeout = 800 * time.Millisecond
	callTimeout      = 2 * time.Second

	maxResponse = 128 << 10
	maxConfig   = 16 << 10
	apiVersion  = "v2"
)

var (
	clusterRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	pinRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	kmsdRE    = regexp.MustCompile(`^[A-Za-z0-9.-]+:[0-9]{1,5}$`)
)

// config is plugin.json.
type config struct {
	Cluster string   `json:"cluster"`
	Kmsd    string   `json:"kmsd"`
	Pins    []string `json:"pins"`
}

func loadConfig(path string) (config, error) {
	f, err := os.Open(path)
	if err != nil {
		return config{}, errors.New("read the plugin config failed")
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, maxConfig))
	dec.DisallowUnknownFields()
	var c config
	if err := dec.Decode(&c); err != nil || dec.More() {
		return config{}, errors.New("the plugin config is not valid JSON of the known fields")
	}
	switch {
	case !clusterRE.MatchString(c.Cluster):
		return config{}, errors.New("the plugin config has no valid cluster")
	case !kmsdRE.MatchString(c.Kmsd):
		return config{}, errors.New("the plugin config has no valid kmsd address")
	case len(c.Pins) == 0 || len(c.Pins) > 2:
		return config{}, errors.New("the plugin config needs one or two pins")
	}
	for _, p := range c.Pins {
		if !pinRE.MatchString(p) {
			return config{}, errors.New("the plugin config holds a pin that is not a SHA-256 in hex")
		}
	}
	return c, nil
}

// backend forwards the calls to kmsd. The config and the client certificate are read for each call, so a change of the pins or a
// rotation of the kubelet certificate needs no restart. It holds paths and nothing else.
type backend struct {
	configPath string
	pkiDir     string
	log        *slog.Logger
}

var _ service.Service = (*backend)(nil)

// clientCert loads the kubelet client certificate and key. The file is a symlink that the kubelet moves at a rotation.
func (b *backend) clientCert(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	p := filepath.Join(b.pkiDir, currentCert)
	cert, err := tls.LoadX509KeyPair(p, p)
	if err != nil {
		return nil, errors.New("load the kubelet client certificate failed")
	}
	return &cert, nil
}

// tlsConfig returns the client configuration. The chain of kmsd is not verified: the public key of the leaf must match one pin.
// VerifyConnection runs on a resumed session too, where VerifyPeerCertificate does not.
func (b *backend) tlsConfig(pins []string) *tls.Config {
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		MaxVersion:           tls.VersionTLS13,
		InsecureSkipVerify:   true, //nolint:gosec // the pin below is the check
		GetClientCertificate: b.clientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("kmsd sent no certificate")
			}
			got := kms.PinOfCertificate(cs.PeerCertificates[0])
			for _, p := range pins {
				if subtle.ConstantTimeCompare([]byte(got), []byte(p)) == 1 {
					return nil
				}
			}
			return errors.New("the public key of kmsd matches no pin")
		},
	}
}

// do posts one JSON request to kmsd and decodes the answer into out. A kmsd error body names a code, never a value.
func (b *backend) do(ctx context.Context, path string, in, out any) error {
	cfg, err := loadConfig(b.configPath)
	if err != nil {
		return err
	}
	var body []byte
	if in != nil {
		if body, err = json.Marshal(in); err != nil {
			return errors.New("encode the request failed")
		}
		defer clear(body)
	}
	d := net.Dialer{Timeout: dialTimeout}
	client := &http.Client{
		Timeout: callTimeout,
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			TLSClientConfig:     b.tlsConfig(cfg.Pins),
			TLSHandshakeTimeout: handshakeTimeout,
			DisableKeepAlives:   true,
		},
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+cfg.Kmsd+path, bytes.NewReader(body))
	if err != nil {
		return errors.New("build the request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("kmsd did not answer")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return errors.New("read the answer of kmsd failed")
	}
	defer clear(raw)
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("kmsd refused the call: %d %s", resp.StatusCode, safeCode(e.Error))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("the answer of kmsd is not valid")
	}
	return nil
}

var codeRE = regexp.MustCompile(`^[a-z_]{1,32}$`)

func safeCode(s string) string {
	if codeRE.MatchString(s) {
		return s
	}
	return "unknown"
}

func (b *backend) logCall(op string, err error) {
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	b.log.Info("kms_plugin_call", "op", op, "outcome", outcome)
}

// Status reports the active key_id that kmsd holds for the cluster of the certificate.
func (b *backend) Status(ctx context.Context) (*service.StatusResponse, error) {
	var st kms.StatusResponse
	err := b.do(ctx, kms.PathStatus, nil, &st)
	b.logCall("status", err)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	if st.KeyID == "" || !st.Healthy {
		return nil, status.Error(codes.Unavailable, "kmsd reports no active key")
	}
	return &service.StatusResponse{Version: apiVersion, Healthz: "ok", KeyID: st.KeyID}, nil
}

// Encrypt asks kmsd to wrap the data key. The data key is cleared after the call.
func (b *backend) Encrypt(ctx context.Context, _ string, plaintext []byte) (*service.EncryptResponse, error) {
	defer clear(plaintext)
	var w kms.WrapResponse
	err := b.do(ctx, kms.PathWrap, kms.WrapRequest{Plaintext: plaintext}, &w)
	b.logCall("encrypt", err)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return &service.EncryptResponse{Ciphertext: w.Ciphertext, KeyID: w.KeyID}, nil
}

// Decrypt asks kmsd to unwrap the data key with the key_id of the request. The answer goes to the caller and nowhere else.
func (b *backend) Decrypt(ctx context.Context, _ string, req *service.DecryptRequest) ([]byte, error) {
	if req == nil || req.KeyID == "" || len(req.Ciphertext) == 0 {
		return nil, status.Error(codes.InvalidArgument, "the request has no key_id or no ciphertext")
	}
	var u kms.UnwrapResponse
	err := b.do(ctx, kms.PathUnwrap, kms.UnwrapRequest{KeyID: req.KeyID, Ciphertext: req.Ciphertext}, &u)
	b.logCall("decrypt", err)
	if err != nil {
		return nil, status.Error(codes.Unavailable, err.Error())
	}
	return u.Plaintext, nil
}

// listen unlinks a stale socket and listens on path. It refuses a path that is no socket and a socket that another process serves.
func listen(path string) (net.Listener, error) {
	fi, err := os.Lstat(path)
	switch {
	case err == nil:
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("the socket path holds a file that is not a socket")
		}
		if c, derr := net.DialTimeout("unix", path, 200*time.Millisecond); derr == nil {
			_ = c.Close()
			return nil, errors.New("another process serves the socket")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("remove the stale socket failed")
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.New("read the socket path failed")
	}
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, errors.New("listen on the socket failed")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, errors.New("set the mode of the socket failed")
	}
	return ln, nil
}

func serve(ctx context.Context, b *backend, socket string) error {
	ln, err := listen(socket)
	if err != nil {
		return err
	}
	gs := grpc.NewServer(grpc.MaxRecvMsgSize(1<<20), grpc.ConnectionTimeout(3*time.Second))
	kmsapi.RegisterKeyManagementServiceServer(gs, service.NewGRPCService(socket, 3*time.Second, b))
	done := make(chan error, 1)
	go func() { done <- gs.Serve(ln) }()
	select {
	case <-ctx.Done():
		gs.GracefulStop()
		return nil
	case err := <-done:
		return err
	}
}

// scanMemoryLimit is the Go memory limit of scan. The scan runs in the cgroup of the serving plugin (32Mi), and the serving
// process keeps GOMEMLIMIT of 24MiB, so the scan stays far below the rest.
const scanMemoryLimit = 6 << 20

func limitScanMemory() { debug.SetMemoryLimit(scanMemoryLimit) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func serveFlags(fs *flag.FlagSet) (cfg, sock, pki *string) {
	return fs.String("config", defaultConfig, "plugin.json"),
		fs.String("socket", defaultSocket, "unix socket of the KMS v2 service"),
		fs.String("pki-dir", defaultPKI, "directory of the kubelet client certificate")
}

func execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return cli.Run(stdout, "kms-plugin", func(out io.Writer) error {
		if len(args) == 0 {
			return errors.New("usage: kms-plugin serve [--config <file>] [--socket <path>] [--pki-dir <dir>] | scan | probe [--socket <path>]")
		}
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		switch args[0] {
		case "serve":
			cfg, sock, pki := serveFlags(fs)
			if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
				return errors.New("usage: kms-plugin serve [--config <file>] [--socket <path>] [--pki-dir <dir>]")
			}
			log := slog.New(slog.NewJSONHandler(stderr, nil))
			return serve(ctx, &backend{configPath: *cfg, pkiDir: *pki, log: log}, *sock)
		case "scan":
			if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
				return errors.New("usage: kms-plugin scan")
			}
			limitScanMemory()
			res, err := scan(stdin)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(res)
		case "probe":
			sock := fs.String("socket", defaultSocket, "unix socket of the KMS v2 service")
			if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
				return errors.New("usage: kms-plugin probe [--socket <path>]")
			}
			id, err := probe(ctx, *sock)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]string{"key_id": id})
		}
		return fmt.Errorf("unknown command %q", strings.TrimSpace(args[0]))
	})
}
