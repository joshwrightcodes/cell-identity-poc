package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cli"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

const (
	defaultSocket  = "/run/mgmtd/ctl/admin.sock"
	ctlTimeout     = 60 * time.Second
	maxCtlResponse = 16 << 20
	maxStepInput   = 16 << 10
	maxBundleInput = 256 << 10
	// maxApproversInput matches the body limit of the admin socket for an approvers route.
	maxApproversInput = 32 << 10
	// maxKeysetsInput matches the body limit of the admin socket for a key set route.
	maxKeysetsInput = 256 << 10
	ctlUsage        = "usage: mgmtd ctl [--socket <path>] [--expect-seq <n>] status | records | pubkey | keys --cell <c> | keys held | keys approve --cell <c> --id <id> (the signature as base64 on standard input) | keycheck --cell <c> | restore --revision <n|latest> | revoke --cell <c> | unrevoke --cell <c> | rotate-key [--stage|--commit|--emergency] | op create|sign --cell <c> --line <text> [--ttl <d>] | op get|close <id> | op list [--cell <c>] | portal request --cell <c>... --bootstrap-sha256 <hex> | portal withdraw --cell <c>... | portal recreate|retry --cell <c> --bootstrap-sha256 <hex> | portal cancel --cell <c> | step sign (the step as JSON on standard input) | bundle sign --target <t> [--author <a>] [--raise-floor] [--no-serve] [--ttl <d>] (the components as JSON on standard input) | bundle get --target <t> | bundle cosign --target <t> | bundle pending --target <t> | bundle approve --target <t> --id <id> [--no-check] (the signature as base64 on standard input) | bundle serve --target <t> [--force] [--envelope -] (an attestation on standard input with --envelope) | approvers get | approvers init|approve --id <id>|restore (an envelope on standard input) | approvers propose [--force] (the directory as JSON on standard input) | keysets get | keysets init|restore (JSON on standard input) | keysets propose --class <c> [--planned|--emergency] (the set as JSON on standard input) | keysets sign --class <c> --id <id> (the signature as base64 on standard input) | keysets serve --class <c> --force (an envelope on standard input) | epoch get | epoch propose --epoch <n> | epoch sign --id <id> (the signature as base64 on standard input) | epoch serve --force (a statement on standard input) | backup | backups"
)

// Hooks that tests replace.
var (
	euid        = os.Geteuid
	afterListen func()
)

// checkAdminDir makes the directory of the admin socket when it is absent, with mode 0700. It
// refuses an existing directory that its own uid does not own, unless the directory has the sticky
// bit, and one that group or others can write, unless the sticky bit stops them from renaming it.
// It returns the directory as checked.
func checkAdminDir(dir string) (fs.FileInfo, error) {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("admin socket directory: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("admin socket directory mode: %w", err)
		}
		return os.Stat(dir)
	case err != nil:
		return nil, fmt.Errorf("admin socket directory: %w", err)
	case !info.IsDir():
		return nil, fmt.Errorf("admin socket directory %s is not a directory", dir)
	}
	sticky := info.Mode()&os.ModeSticky != 0
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != euid() && !sticky {
		return nil, fmt.Errorf("admin socket directory %s is owned by uid %d, not by this process (uid %d); another uid could replace it", dir, st.Uid, euid())
	}
	if info.Mode().Perm()&0o022 != 0 && !sticky {
		return nil, fmt.Errorf("admin socket directory %s is writable by group or others (mode %v); mgmtd creates its own directory under the shared volume, and the volume must be mounted in the mgmtd container only", dir, info.Mode().Perm())
	}
	return info, nil
}

// listenAdmin listens on the unix socket at path. The socket is made under a restrictive umask and
// then set to mode 0600, and a stale socket file is removed first.
func listenAdmin(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	before, err := checkAdminDir(dir)
	if err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("admin socket path %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale admin socket: %w", err)
		}
	}
	old := syscall.Umask(0o177)
	ln, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("admin socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("admin socket mode: %w", err)
	}
	if afterListen != nil {
		afterListen()
	}
	// The directory must be the one that passed the check. A rename of the directory between the
	// check and the bind leaves another inode at this path.
	if after, err := os.Stat(dir); err != nil || !os.SameFile(before, after) {
		_ = ln.Close()
		return nil, fmt.Errorf("admin socket directory %s changed while the socket was made", dir)
	}
	return ln, nil
}

// serveAdmin serves h on ln until ctx ends.
func serveAdmin(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// keysApproveRequest returns the admin request of `ctl keys approve`. The signature comes from in as
// standard base64.
func keysApproveRequest(cell, id string, in io.Reader) (method, path string, body io.Reader, err error) {
	const need = "keys approve needs the signature as standard base64 on standard input"
	if cell == "" || id == "" {
		return "", "", nil, errors.New("keys approve needs --cell and --id")
	}
	if in == nil {
		return "", "", nil, errors.New(need)
	}
	b, err := io.ReadAll(io.LimitReader(in, maxKeysetsInput+1))
	if err != nil || len(b) > maxKeysetsInput {
		return "", "", nil, errors.New(need)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(sig) == 0 {
		return "", "", nil, errors.New(need)
	}
	req, err := json.Marshal(mgmtapi.KeysApprove{Signature: sig})
	if err != nil {
		return "", "", nil, err
	}
	return http.MethodPost, "/keys/" + url.PathEscape(cell) + "/approve/" + url.PathEscape(id), bytes.NewReader(req), nil
}

// ctlCommand runs one command against the admin socket and prints its answer as one JSON line.
func ctlCommand(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer) int {
	fs := newFlags("ctl")
	socket := fs.String("socket", defaultSocket, "admin socket")
	expect := fs.String("expect-seq", "", "run a change only at this state version")
	if err := fs.Parse(args); err != nil {
		cli.Fail(stdout, name, fmt.Errorf("%w; %s", err, ctlUsage))
		return exitConfig
	}
	rest := fs.Args()
	if len(rest) == 0 {
		cli.Fail(stdout, name, errors.New(ctlUsage))
		return exitConfig
	}
	sub := newFlags("ctl " + rest[0])
	var cells []string
	sub.Func("cell", "cell name; portal request and portal withdraw take it more than once", func(v string) error {
		cells = append(cells, v)
		return nil
	})
	revision := sub.String("revision", "", "revision counter or latest")
	stage := sub.Bool("stage", false, "rotate-key: make the next signing key")
	commit := sub.Bool("commit", false, "rotate-key: make the staged key the signing key")
	emergency := sub.Bool("emergency", false, "rotate-key: stage a new key and propose the quorum set that holds it alone, or with no key set held rotate at once; keysets propose: skip the change gate for a change that the quorum signs")
	line := sub.String("line", "", "op create, op sign: the line of a demo.append operation")
	ttl := sub.String("ttl", "", "op create, op sign: the lifetime of the operation, for example 10m")
	kind := sub.String("kind", "demo.append", "op create, op sign: the kind of the operation")
	id := sub.String("id", "", "op get, op close, bundle approve, keysets sign: the operation ID, the approver ID or the recovery key ID")
	epochN := sub.Uint64("epoch", 0, "epoch propose: the epoch of the statement")
	class := sub.String("class", "", "keysets propose, sign, serve: the key set class")
	planned := sub.Bool("planned", false, "keysets propose: the planned rule of a mgmt-keys change")
	target := sub.String("target", "", "bundle sign, get, cosign, pending, approve, serve: the cell or the control plane")
	force := sub.Bool("force", false, "approvers propose: adopt the directory at once, with no approval; bundle serve: serve the pending set with no check; keysets serve: put the envelope into every record with no check; epoch serve: sign a spec at the epoch of the statement with no check")
	noServe := sub.Bool("no-serve", false, "bundle sign: sign the set and never offer it")
	author := sub.String("author", "", "bundle sign: the label of the party that asked for the set")
	raiseFloor := sub.Bool("raise-floor", false, "bundle sign: set the floor of the statement to the set version")
	noCheck := sub.Bool("no-check", false, "bundle approve: attach the signature with no check, and never serve")
	envelope := sub.String("envelope", "", "bundle serve: - reads an attestation from standard input and wraps it in a new operation")
	digest := sub.String("bootstrap-sha256", "", "portal request, recreate, retry: the SHA-256 of the bootstrap bundle, as 64 lowercase hex characters")
	subArgs := rest[1:]
	opSub := ""
	if verbs, ok := map[string]string{"op": "create, sign, get, list or close", "portal": "request, withdraw, recreate, retry or cancel", "step": "sign", "bundle": "sign, get, cosign, pending, approve or serve", "approvers": "get, init, propose, approve or restore", "keysets": "get, init, propose, sign, restore or serve", "epoch": "get, propose, sign or serve"}[rest[0]]; ok {
		if len(subArgs) == 0 {
			cli.Fail(stdout, name, fmt.Errorf("%s needs %s; %s", rest[0], verbs, ctlUsage))
			return exitConfig
		}
		opSub, subArgs = subArgs[0], subArgs[1:]
	}
	if rest[0] == "keys" && len(subArgs) > 0 && (subArgs[0] == "held" || subArgs[0] == "approve") {
		opSub, subArgs = subArgs[0], subArgs[1:]
	}
	if err := sub.Parse(subArgs); err != nil {
		cli.Fail(stdout, name, fmt.Errorf("%w; %s", err, ctlUsage))
		return exitConfig
	}
	if sub.NArg() > 0 {
		if opSub != "get" && opSub != "close" || sub.NArg() > 1 || *id != "" {
			cli.Fail(stdout, name, fmt.Errorf("unexpected argument %q; %s", sub.Arg(0), ctlUsage))
			return exitConfig
		}
		*id = sub.Arg(0)
	}
	given := map[string]bool{}
	sub.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for flagName := range given {
		if !flagApplies(rest[0], opSub, flagName) {
			what := rest[0]
			if opSub != "" {
				what += " " + opSub
			}
			cli.Fail(stdout, name, fmt.Errorf("--%s does not apply to %s; %s", flagName, what, ctlUsage))
			return exitConfig
		}
	}
	cell := ""
	if len(cells) > 0 {
		cell = cells[0]
	}
	if len(cells) > 1 && !(rest[0] == "portal" && (opSub == "request" || opSub == "withdraw")) {
		cli.Fail(stdout, name, fmt.Errorf("--cell may appear once here, and more than once only for portal request and portal withdraw; %s", ctlUsage))
		return exitConfig
	}
	query := ""
	if *expect != "" {
		if _, err := strconv.ParseUint(*expect, 10, 64); err != nil {
			cli.Fail(stdout, name, errors.New("--expect-seq must be a state version number"))
			return exitConfig
		}
		query = "?expect-seq=" + *expect
	}
	if query != "" && !slices.Contains([]string{"keycheck", "restore", "rotate-key"}, rest[0]) {
		cli.Fail(stdout, name, fmt.Errorf("--expect-seq applies only to keycheck, restore and rotate-key, not %s", rest[0]))
		return exitConfig
	}
	var method, path string
	var body io.Reader
	switch rest[0] {
	case "status":
		method, path = http.MethodGet, "/status"
	case "records":
		method, path = http.MethodGet, "/records"
	case "pubkey":
		method, path = http.MethodGet, "/pubkey"
	case "keys":
		switch opSub {
		case "held":
			method, path = http.MethodGet, "/keys/held"
		case "approve":
			var err error
			if method, path, body, err = keysApproveRequest(cell, *id, stdin); err != nil {
				cli.Fail(stdout, name, err)
				return exitConfig
			}
		default:
			if cell == "" {
				cli.Fail(stdout, name, errors.New("keys needs --cell"))
				return exitConfig
			}
			method, path = http.MethodGet, "/keys/"+url.PathEscape(cell)
		}
	case "keycheck":
		if cell == "" {
			cli.Fail(stdout, name, errors.New("keycheck needs --cell"))
			return exitConfig
		}
		method, path = http.MethodPost, "/keycheck/"+url.PathEscape(cell)+query
	case "revoke", "unrevoke":
		if cell == "" {
			cli.Fail(stdout, name, fmt.Errorf("%s needs --cell", rest[0]))
			return exitConfig
		}
		method, path = http.MethodPost, "/"+rest[0]+"/"+url.PathEscape(cell)
	case "restore":
		if *revision == "" {
			cli.Fail(stdout, name, errors.New("restore needs --revision"))
			return exitConfig
		}
		method, path = http.MethodPost, "/restore/"+url.PathEscape(*revision)+query
	case "rotate-key":
		modes := 0
		for _, set := range []bool{*stage, *commit, *emergency} {
			if set {
				modes++
			}
		}
		if modes > 1 {
			cli.Fail(stdout, name, errors.New("rotate-key takes at most one of --stage, --commit and --emergency"))
			return exitConfig
		}
		// With no flag the command is the emergency rotation, as it was before the stage.
		mode := ""
		switch {
		case *stage:
			mode = "stage=1"
		case *commit:
			mode = "commit=1"
		}
		method, path = http.MethodPost, "/rotate-key"+joinQuery(query, mode)
	case "op":
		var err error
		if method, path, body, err = opRequest(opSub, cell, *kind, *line, *ttl, *id); err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
	case "portal":
		var err error
		if method, path, body, err = portalRequest(opSub, cells, *digest); err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
	case "bundle":
		var err error
		if method, path, body, err = bundleRequest(opSub, bundleArgs{target: *target, noServe: *noServe, ttl: *ttl, author: *author, raiseFloor: *raiseFloor, id: *id, noCheck: *noCheck, force: *force, envelope: *envelope}, stdin); err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
	case "approvers":
		var err error
		if method, path, body, err = approversRequest(opSub, *id, *force, stdin); err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
	case "keysets":
		var err error
		if method, path, body, err = keysetsRequest(opSub, keysetsArgs{class: *class, id: *id, planned: *planned, emergency: *emergency, force: *force}, stdin); err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
	case "epoch":
		var err error
		if method, path, body, err = epochRequest(opSub, epochArgs{epoch: *epochN, id: *id, force: *force}, stdin); err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
	case "backup":
		method, path = http.MethodPost, "/backup"
	case "backups":
		method, path = http.MethodGet, "/backups"
	case "step":
		if opSub != "sign" {
			cli.Fail(stdout, name, fmt.Errorf("unknown step command %q; %s", opSub, ctlUsage))
			return exitConfig
		}
		in, err := readStepInput(stdin)
		if err != nil {
			cli.Fail(stdout, name, err)
			return exitConfig
		}
		method, path, body = http.MethodPost, "/steps/sign", bytes.NewReader(in)
	default:
		cli.Fail(stdout, name, fmt.Errorf("unknown ctl command %q; %s", rest[0], ctlUsage))
		return exitConfig
	}
	return cli.Run(stdout, name, func(out io.Writer) error {
		return ctlRequest(ctx, *socket, method, path, body, out)
	})
}

func ctlRequest(ctx context.Context, socket, method, path string, body io.Reader, out io.Writer) error {
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s is not a socket", socket)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != euid() && euid() != 0 {
			return fmt.Errorf("%s is owned by uid %d, not by this user (uid %d)", socket, st.Uid, euid())
		}
	}
	client := &http.Client{
		Timeout: ctlTimeout,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, method, "http://mgmtd"+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("admin socket %s: %w", socket, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxCtlResponse))
	if err != nil {
		return fmt.Errorf("read the answer: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		var e adminFailure
		if json.Unmarshal(answer, &e) == nil && e.Message != "" {
			return &e
		}
		return fmt.Errorf("admin socket answered %s", resp.Status)
	}
	var one bytes.Buffer
	if err := json.Compact(&one, answer); err != nil {
		return fmt.Errorf("the answer is not JSON: %w", err)
	}
	one.WriteByte('\n')
	_, err = out.Write(one.Bytes())
	return err
}

// flagApplies reports whether the subcommand flag applies to the command (and the op subcommand).
func flagApplies(command, opSub, flagName string) bool {
	switch command {
	case "keys":
		switch opSub {
		case "held":
			return false
		case "approve":
			return flagName == "cell" || flagName == "id"
		}
		return flagName == "cell"
	case "keycheck", "revoke", "unrevoke":
		return flagName == "cell"
	case "restore":
		return flagName == "revision"
	case "rotate-key":
		return flagName == "stage" || flagName == "commit" || flagName == "emergency"
	case "portal":
		switch opSub {
		case "request", "recreate", "retry":
			return flagName == "cell" || flagName == "bootstrap-sha256"
		case "withdraw", "cancel":
			return flagName == "cell"
		}
	case "bundle":
		switch opSub {
		case "sign":
			return flagName == "target" || flagName == "no-serve" || flagName == "ttl" || flagName == "author" || flagName == "raise-floor"
		case "get", "cosign", "pending":
			return flagName == "target"
		case "approve":
			return flagName == "target" || flagName == "id" || flagName == "no-check"
		case "serve":
			return flagName == "target" || flagName == "force" || flagName == "envelope"
		}
	case "approvers":
		switch opSub {
		case "propose":
			return flagName == "force"
		case "approve":
			return flagName == "id"
		}
	case "keysets":
		switch opSub {
		case "propose":
			return flagName == "class" || flagName == "planned" || flagName == "emergency"
		case "sign":
			return flagName == "class" || flagName == "id"
		case "serve":
			return flagName == "class" || flagName == "force"
		}
	case "epoch":
		switch opSub {
		case "propose":
			return flagName == "epoch"
		case "sign":
			return flagName == "id"
		case "serve":
			return flagName == "force"
		}
	case "op":
		switch opSub {
		case "create", "sign":
			return flagName == "cell" || flagName == "line" || flagName == "ttl" || flagName == "kind"
		case "get", "close":
			return flagName == "id"
		case "list":
			return flagName == "cell"
		}
	}
	return false
}

// portalRequest returns the admin request of `ctl portal <sub>`. request and withdraw take one cell
// or more, and the other commands take exactly one. A digest goes with request, recreate and retry,
// and the plane checks its shape.
func portalRequest(sub string, cells []string, digest string) (method, path string, body io.Reader, err error) {
	var wantDigest, oneCell bool
	switch sub {
	case "request":
		wantDigest = true
	case "withdraw":
	case "recreate", "retry":
		wantDigest, oneCell = true, true
	case "cancel":
		oneCell = true
	default:
		return "", "", nil, fmt.Errorf("unknown portal command %q; %s", sub, ctlUsage)
	}
	switch {
	case len(cells) == 0 || oneCell && len(cells) != 1:
		return "", "", nil, fmt.Errorf("portal %s needs --cell%s", sub, map[bool]string{true: " once", false: ""}[oneCell])
	case wantDigest && digest == "":
		return "", "", nil, fmt.Errorf("portal %s needs --bootstrap-sha256", sub)
	}
	req, err := json.Marshal(mgmtapi.PortalRequest{Cells: cells, BootstrapSHA256: digest})
	if err != nil {
		return "", "", nil, err
	}
	return http.MethodPost, "/portal/" + sub, bytes.NewReader(req), nil
}

// bundleArgs holds the flags of `ctl bundle`.
type bundleArgs struct {
	target, ttl, author, id, envelope string
	noServe, raiseFloor, noCheck      bool
	force                             bool
}

// bundleRequest returns the admin request of `ctl bundle <sub>`. sign reads the component list from
// in, and the plane checks it. get asks for the set that the plane shows for the target, cosign for
// the attestation and the cosign bundle that the plane holds now for it, and pending for the set
// that waits for approvals. approve reads one signature as standard base64 from in. serve reads an
// attestation from in only with --envelope -.
func bundleRequest(sub string, a bundleArgs, in io.Reader) (method, path string, body io.Reader, err error) {
	if a.target == "" {
		return "", "", nil, fmt.Errorf("bundle %s needs --target", sub)
	}
	switch sub {
	case "sign":
		comps, err := readBundleInput(in)
		if err != nil {
			return "", "", nil, err
		}
		q := url.Values{"target": {a.target}}
		if a.noServe {
			q.Set("serve", "0")
		}
		if a.ttl != "" {
			q.Set("ttl", a.ttl)
		}
		if a.author != "" {
			q.Set("author", a.author)
		}
		if a.raiseFloor {
			q.Set("raise_floor", "1")
		}
		return http.MethodPost, "/bundles?" + q.Encode(), bytes.NewReader(comps), nil
	case "get":
		return http.MethodGet, "/bundles?" + url.Values{"target": {a.target}}.Encode(), nil, nil
	case "cosign":
		return http.MethodGet, "/bundles/cosign?" + url.Values{"target": {a.target}}.Encode(), nil, nil
	case "pending":
		return http.MethodGet, "/bundles/pending?" + url.Values{"target": {a.target}}.Encode(), nil, nil
	case "approve":
		if a.id == "" {
			return "", "", nil, errors.New("bundle approve needs --id")
		}
		raw, err := readBundleInput(in)
		if err != nil {
			return "", "", nil, err
		}
		sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(sig) == 0 {
			return "", "", nil, errors.New("bundle approve needs the signature as standard base64 on standard input")
		}
		req, err := json.Marshal(mgmtapi.ApprovalRequest{ID: a.id, Signature: sig, NoCheck: a.noCheck})
		if err != nil {
			return "", "", nil, err
		}
		return http.MethodPost, "/bundles/approve?" + url.Values{"target": {a.target}}.Encode(), bytes.NewReader(req), nil
	case "serve":
		req := mgmtapi.ServeRequest{Force: a.force}
		switch a.envelope {
		case "":
		case "-":
			raw, err := readBundleInput(in)
			if err != nil {
				return "", "", nil, err
			}
			req.Envelope = bytes.TrimSpace(raw)
		default:
			return "", "", nil, errors.New("bundle serve takes --envelope - only")
		}
		b, err := json.Marshal(req)
		if err != nil {
			return "", "", nil, err
		}
		return http.MethodPost, "/bundles/serve?" + url.Values{"target": {a.target}}.Encode(), bytes.NewReader(b), nil
	}
	return "", "", nil, fmt.Errorf("unknown bundle command %q; %s", sub, ctlUsage)
}

// approversRequest returns the admin request of `ctl approvers <sub>`. init, approve and restore
// read a directory envelope from in, and propose reads the unsigned directory as JSON. The plane
// checks each body.
func approversRequest(sub, id string, force bool, in io.Reader) (method, path string, body io.Reader, err error) {
	if sub == "get" {
		return http.MethodGet, "/approvers", nil, nil
	}
	switch sub {
	case "init", "propose", "restore":
	case "approve":
		if id == "" {
			return "", "", nil, errors.New("approvers approve needs --id")
		}
	default:
		return "", "", nil, fmt.Errorf("unknown approvers command %q; %s", sub, ctlUsage)
	}
	if in == nil {
		return "", "", nil, fmt.Errorf("approvers %s needs its input on standard input", sub)
	}
	b, err := io.ReadAll(io.LimitReader(in, maxApproversInput+1))
	if err != nil {
		return "", "", nil, fmt.Errorf("read standard input: %w", err)
	}
	if len(b) > maxApproversInput {
		return "", "", nil, fmt.Errorf("the input on standard input is larger than %d bytes", maxApproversInput)
	}
	path = "/approvers/" + sub
	switch {
	case sub == "approve":
		path += "/" + url.PathEscape(id)
	case sub == "propose" && force:
		path += "?force=1"
	}
	return http.MethodPost, path, bytes.NewReader(b), nil
}

// keysetsArgs holds the flags of `ctl keysets`.
type keysetsArgs struct {
	class, id                 string
	planned, emergency, force bool
}

// keysetsRequest returns the admin request of `ctl keysets <sub>`. get reads the held sets. init and
// restore read a JSON body from in, and propose reads the unsigned set as JSON. sign reads one
// signature as standard base64, and serve reads an envelope. The plane checks each body.
func keysetsRequest(sub string, a keysetsArgs, in io.Reader) (method, path string, body io.Reader, err error) {
	if sub == "get" {
		return http.MethodGet, "/keysets", nil, nil
	}
	switch sub {
	case "init", "restore":
		path = "/keysets/" + sub
	case "propose", "sign", "serve":
		if a.class == "" {
			return "", "", nil, fmt.Errorf("keysets %s needs --class", sub)
		}
		path = "/keysets/" + url.PathEscape(a.class) + "/" + sub
	default:
		return "", "", nil, fmt.Errorf("unknown keysets command %q; %s", sub, ctlUsage)
	}
	q := url.Values{}
	switch sub {
	case "propose":
		if a.planned && a.emergency {
			return "", "", nil, errors.New("keysets propose takes at most one of --planned and --emergency")
		}
		if a.planned {
			q.Set("planned", "1")
		}
		if a.emergency {
			q.Set("emergency", "1")
		}
	case "sign":
		if a.id == "" {
			return "", "", nil, errors.New("keysets sign needs --id")
		}
		path += "/" + url.PathEscape(a.id)
	case "serve":
		if !a.force {
			return "", "", nil, errors.New("keysets serve needs --force")
		}
		q.Set("force", "1")
	}
	if in == nil {
		return "", "", nil, fmt.Errorf("keysets %s needs its input on standard input", sub)
	}
	b, err := io.ReadAll(io.LimitReader(in, maxKeysetsInput+1))
	if err != nil {
		return "", "", nil, fmt.Errorf("read standard input: %w", err)
	}
	if len(b) > maxKeysetsInput {
		return "", "", nil, fmt.Errorf("the input on standard input is larger than %d bytes", maxKeysetsInput)
	}
	if sub == "sign" {
		sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(sig) == 0 {
			return "", "", nil, errors.New("keysets sign needs the signature as standard base64 on standard input")
		}
		if b, err = json.Marshal(mgmtapi.KeysetSign{Signature: sig}); err != nil {
			return "", "", nil, err
		}
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return http.MethodPost, path, bytes.NewReader(b), nil
}

// epochArgs holds the flags of `ctl epoch`.
type epochArgs struct {
	epoch uint64
	id    string
	force bool
}

// epochRequest returns the admin request of `ctl epoch <sub>`. get reads the held statement and
// the proposal. propose takes the epoch from --epoch. sign reads one signature as standard base64,
// and serve reads an epoch statement. The plane checks each body.
func epochRequest(sub string, a epochArgs, in io.Reader) (method, path string, body io.Reader, err error) {
	switch sub {
	case "get":
		return http.MethodGet, "/epoch", nil, nil
	case "propose":
		if a.epoch == 0 {
			return "", "", nil, errors.New("epoch propose needs --epoch")
		}
		return http.MethodPost, "/epoch/propose?epoch=" + strconv.FormatUint(a.epoch, 10), nil, nil
	case "sign":
		if a.id == "" {
			return "", "", nil, errors.New("epoch sign needs --id")
		}
		path = "/epoch/sign/" + url.PathEscape(a.id)
	case "serve":
		if !a.force {
			return "", "", nil, errors.New("epoch serve needs --force")
		}
		path = "/epoch/serve?force=1"
	default:
		return "", "", nil, fmt.Errorf("unknown epoch command %q; %s", sub, ctlUsage)
	}
	if in == nil {
		return "", "", nil, fmt.Errorf("epoch %s needs its input on standard input", sub)
	}
	b, err := io.ReadAll(io.LimitReader(in, maxKeysetsInput+1))
	if err != nil {
		return "", "", nil, fmt.Errorf("read standard input: %w", err)
	}
	if len(b) > maxKeysetsInput {
		return "", "", nil, fmt.Errorf("the input on standard input is larger than %d bytes", maxKeysetsInput)
	}
	if sub == "sign" {
		sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(sig) == 0 {
			return "", "", nil, errors.New("epoch sign needs the signature as standard base64 on standard input")
		}
		if b, err = json.Marshal(mgmtapi.KeysetSign{Signature: sig}); err != nil {
			return "", "", nil, err
		}
	}
	return http.MethodPost, path, bytes.NewReader(b), nil
}

// readBundleInput reads the component list of `ctl bundle sign` from in, at most maxBundleInput bytes.
func readBundleInput(in io.Reader) ([]byte, error) {
	if in == nil {
		return nil, errors.New("bundle sign needs the components as JSON on standard input")
	}
	b, err := io.ReadAll(io.LimitReader(in, maxBundleInput+1))
	if err != nil {
		return nil, fmt.Errorf("read the components from standard input: %w", err)
	}
	if len(b) > maxBundleInput {
		return nil, fmt.Errorf("the components on standard input are larger than %d bytes", maxBundleInput)
	}
	return b, nil
}

// readStepInput reads the step body of `ctl step sign` from in, at most maxStepInput bytes.
func readStepInput(in io.Reader) ([]byte, error) {
	if in == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(in, maxStepInput+1))
	if err != nil {
		return nil, fmt.Errorf("read the step from standard input: %w", err)
	}
	if len(b) > maxStepInput {
		return nil, fmt.Errorf("the step on standard input is larger than %d bytes", maxStepInput)
	}
	return b, nil
}

// joinQuery adds the query part extra to query, which is empty or starts with ?.
func joinQuery(query, extra string) string {
	switch {
	case extra == "":
		return query
	case query == "":
		return "?" + extra
	}
	return query + "&" + extra
}

// opRequest returns the admin request of `ctl op <sub>`. create and sign take --cell and --line, and
// sign records the operation and signs it without serving it.
func opRequest(sub, cell, kind, line, ttl, id string) (method, path string, body io.Reader, err error) {
	switch sub {
	case "create", "sign":
		if cell == "" || line == "" {
			return "", "", nil, fmt.Errorf("op %s needs --cell and --line", sub)
		}
		args, err := json.Marshal(map[string]string{"line": line})
		if err != nil {
			return "", "", nil, err
		}
		req, err := json.Marshal(struct {
			Cell string          `json:"cell"`
			Kind string          `json:"kind"`
			Args json.RawMessage `json:"args"`
			TTL  string          `json:"ttl,omitempty"`
		}{cell, kind, args, ttl})
		if err != nil {
			return "", "", nil, err
		}
		path = "/ops"
		if sub == "sign" {
			path += "?serve=0"
		}
		return http.MethodPost, path, bytes.NewReader(req), nil
	case "get", "close":
		if id == "" {
			return "", "", nil, fmt.Errorf("op %s needs an operation ID", sub)
		}
		if sub == "get" {
			return http.MethodGet, "/ops/" + url.PathEscape(id), nil, nil
		}
		return http.MethodPost, "/ops/" + url.PathEscape(id) + "/close", nil, nil
	case "list":
		path = "/ops"
		if cell != "" {
			path += "?cell=" + url.QueryEscape(cell)
		}
		return http.MethodGet, path, nil, nil
	}
	return "", "", nil, fmt.Errorf("unknown op command %q; %s", sub, ctlUsage)
}

// adminFailure is an error answer of the admin socket. LogAttrs puts the reason and the rotated
// flag on the error line, so that a script matches a field and not the text.
type adminFailure struct {
	Message string `json:"error"`
	Reason  string `json:"reason"`
	Rotated bool   `json:"rotated"`
	Staged  bool   `json:"staged"`
}

func (e *adminFailure) Error() string { return e.Message }

func (e *adminFailure) LogAttrs() []any {
	var a []any
	if e.Reason != "" {
		a = append(a, "reason", e.Reason)
	}
	if e.Rotated {
		a = append(a, "rotated", true)
	}
	if e.Staged {
		a = append(a, "staged", true)
	}
	return a
}
