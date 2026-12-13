package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmt"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool/kubetoken"
)

type stubKeys struct{}

func (stubKeys) Keys(_ context.Context, cell string) (mgmtapi.ClusterKeys, error) {
	return mgmtapi.ClusterKeys{Name: cell, Issuer: "https://" + cell + ".test", JWKS: json.RawMessage(`{"keys":[]}`)}, nil
}

func TestAdminCommandsPrintOneLine(t *testing.T) {
	f := newFixture(t)
	in, err := mgmt.LoadIntent(f.args["intent"])
	must(t, err)
	plane, err := mgmt.NewPlane(mgmt.Config{
		AssumeReport: true, Intent: in, KeyPath: filepath.Join(f.dir, "data", "ed25519.key"), Keys: stubKeys{},
		Store: &mgmt.FileStore{Path: filepath.Join(f.dir, "data", "state.json")},
	})
	must(t, err)
	requestCell(t, plane)
	var published atomic.Int32
	publish := func(context.Context, ed25519.PublicKey) error { published.Add(1); return nil }
	sock := filepath.Join(f.sockDir, "c.sock")
	ln, err := listenAdmin(sock)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go serveAdmin(ctx, ln, mgmt.NewAdminHandler(plane, publish))
	info, err := os.Stat(sock)
	must(t, err)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", info.Mode())
	}

	ctl := func(args ...string) (int, string) {
		var out bytes.Buffer
		code := execute(ctx, append([]string{"ctl", "--socket", sock}, args...), &out, f.deps())
		return code, out.String()
	}
	oneLine := func(args ...string) map[string]any {
		t.Helper()
		code, out := ctl(args...)
		if code != 0 || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
			t.Fatalf("ctl %v: exit %d output %q", args, code, out)
		}
		var m map[string]any
		must(t, json.Unmarshal([]byte(out), &m))
		return m
	}
	st := oneLine("status")
	if st["env"] != "dev" || st["seq"] == nil || st["seq"].(float64) == 0 {
		t.Fatalf("status %v", st)
	}
	if recs := oneLine("records"); len(recs) != 0 {
		t.Fatalf("records %v", recs)
	}
	pk := oneLine("pubkey")
	if len(pk) != 1 || pk["spec.pub"] == "" {
		t.Fatalf("pubkey %v", pk)
	}
	if k := oneLine("keys", "--cell", "dev-cell-1"); k["issuer"] != "https://dev-cell-1.test" {
		t.Fatalf("keys %v", k)
	}
	if k := oneLine("keycheck", "--cell", "dev-cell-1"); k["result"] != "not_bound" {
		t.Fatalf("keycheck %v", k)
	}
	if r := oneLine("restore", "--revision", "latest"); r["restoreActive"] != false {
		t.Fatalf("restore %v", r)
	}

	// A stale --expect-seq is a conflict and an error line, and changes nothing.
	seq := st["seq"].(float64)
	code, out := ctl("--expect-seq", "0", "rotate-key", "--emergency")
	lines := jsonLines(t, out)
	if code != 1 || len(lines) != 1 || !strings.Contains(lines[0]["error"].(string), "conflict") || published.Load() != 0 {
		t.Fatalf("stale rotate: %d %q", code, out)
	}
	if after := oneLine("status"); after["seq"] != st["seq"] {
		t.Fatalf("seq moved from %v to %v", st["seq"], after["seq"])
	}
	rot := oneLine("--expect-seq", itoa(int(seq)), "rotate-key", "--emergency")
	if rot["spec.pub"] == pk["spec.pub"] || published.Load() != 1 {
		t.Fatalf("rotate %v, published %d", rot, published.Load())
	}
	if now := oneLine("pubkey"); now["spec.pub"] != rot["spec.pub"] {
		t.Fatal("pubkey after the rotation")
	}

	for name, args := range map[string][]string{
		"no_command": {}, "unknown": {"nope"}, "keys_without_cell": {"keys"},
		"restore_without_revision": {"restore"}, "bad_expect": {"--expect-seq", "x", "status"},
		"rotate_two_modes": {"rotate-key", "--stage", "--commit"}, "rotate_stage_emergency": {"rotate-key", "--stage", "--emergency"},
		"flag_of_another_command": {"keycheck", "--cell", "dev-cell-1", "--stage"}, "op_flag_on_status": {"status", "--line", "x"},
		"revision_on_keys": {"keys", "--cell", "dev-cell-1", "--revision", "1"}, "line_on_op_get": {"op", "get", "--line", "x", "--id", "a"},
		"op_without_command": {"op"}, "op_unknown": {"op", "nope"}, "op_create_without_line": {"op", "create", "--cell", "dev-cell-1"},
		"op_get_without_id": {"op", "get"}, "op_get_two_ids": {"op", "get", "a", "b"}, "op_list_with_id": {"op", "list", "x"},
	} {
		code, out := ctl(args...)
		if code == 0 || len(jsonLines(t, out)) != 1 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
	var absent bytes.Buffer
	exit := execute(ctx, []string{"ctl", "--socket", filepath.Join(f.sockDir, "absent.sock"), "status"}, &absent, f.deps())
	if exit != 1 || len(jsonLines(t, absent.String())) != 1 {
		t.Fatalf("absent socket: %d %q", exit, absent.String())
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func newAdminRig(t *testing.T, publish func(context.Context, ed25519.PublicKey) error) (func(args ...string) (int, string), *mgmt.Plane) {
	t.Helper()
	f := newFixture(t)
	in, err := mgmt.LoadIntent(f.args["intent"])
	must(t, err)
	plane, err := mgmt.NewPlane(mgmt.Config{
		AssumeReport: true, Intent: in, KeyPath: filepath.Join(f.dir, "data", "ed25519.key"), Keys: stubKeys{},
		Store: &mgmt.FileStore{Path: filepath.Join(f.dir, "data", "state.json")},
	})
	must(t, err)
	requestCell(t, plane)
	sock := filepath.Join(f.sockDir, "c.sock")
	ln, err := listenAdmin(sock)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go serveAdmin(ctx, ln, mgmt.NewAdminHandler(plane, publish))
	return func(args ...string) (int, string) {
		var out bytes.Buffer
		code := execute(ctx, append([]string{"ctl", "--socket", sock}, args...), &out, f.deps())
		return code, out.String()
	}, plane
}

// A stale --expect-seq stops every guarded command through ctl, and changes nothing.
func TestCtlExpectSeqGuardsEveryChange(t *testing.T) {
	ctl, plane := newAdminRig(t, func(context.Context, ed25519.PublicKey) error { return nil })
	before := plane.Status().Seq
	pub := plane.PublicKey()
	for _, args := range [][]string{
		{"--expect-seq", "0", "keycheck", "--cell", "dev-cell-1"},
		{"--expect-seq", "0", "restore", "--revision", "1"},
		{"--expect-seq", "0", "restore", "--revision", "latest"},
		{"--expect-seq", "0", "rotate-key", "--stage"},
		{"--expect-seq", "0", "rotate-key", "--emergency"},
	} {
		code, out := ctl(args...)
		lines := jsonLines(t, out)
		if code != 1 || len(lines) != 1 || lines[0]["reason"] != "conflict" {
			t.Errorf("%v: exit %d, output %q", args, code, out)
		}
	}
	if plane.Status().Seq != before || !plane.PublicKey().Equal(pub) || plane.Status().RestoreActive {
		t.Fatal("a stale command changed state")
	}
	// A GET command refuses the flag.
	for _, c := range []string{"status", "records", "pubkey"} {
		if code, out := ctl("--expect-seq", "1", c); code != 2 || len(jsonLines(t, out)) != 1 {
			t.Errorf("%s with --expect-seq: exit %d output %q", c, code, out)
		}
	}
}

func TestCtlPrintsReasonAndRotated(t *testing.T) {
	ctl, _ := newAdminRig(t, func(context.Context, ed25519.PublicKey) error { return errors.New("api down") })
	code, out := ctl("restore", "--revision", "99")
	lines := jsonLines(t, out)
	if code != 1 || len(lines) != 1 || lines[0]["reason"] != "not_found" {
		t.Fatalf("restore of an unknown revision: %d %q", code, out)
	}
	code, out = ctl("rotate-key", "--emergency")
	lines = jsonLines(t, out)
	if code != 1 || len(lines) != 1 || lines[0]["rotated"] != true || !strings.Contains(lines[0]["error"].(string), "api down") {
		t.Fatalf("rotate with a failing publish: %d %q", code, out)
	}
}

func TestListenAdminDirectory(t *testing.T) {
	base, err := os.MkdirTemp("", "ad")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	// A directory that mgmtd creates has mode 0700.
	ln, err := listenAdmin(filepath.Join(base, "new", "a.sock"))
	must(t, err)
	ln.Close()
	if info, _ := os.Stat(filepath.Join(base, "new")); info.Mode().Perm() != 0o700 {
		t.Fatalf("created directory mode %v", info.Mode().Perm())
	}
	// A directory that group or others can write is refused.
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777} {
		dir := filepath.Join(base, "open"+mode.String())
		must(t, os.Mkdir(dir, 0o700))
		must(t, os.Chmod(dir, mode))
		if _, err := listenAdmin(filepath.Join(dir, "a.sock")); err == nil {
			t.Errorf("directory mode %v was accepted", mode)
		}
	}
	// A directory with mode 0755 that the process owns is fine.
	dir := filepath.Join(base, "ok")
	must(t, os.Mkdir(dir, 0o700))
	must(t, os.Chmod(dir, 0o755))
	ln, err = listenAdmin(filepath.Join(dir, "a.sock"))
	must(t, err)
	ln.Close()
}

// The admin directory must belong to the process, unless it has the sticky bit.
func TestListenAdminRefusesAForeignDirectory(t *testing.T) {
	base, err := os.MkdirTemp("", "fo")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir := filepath.Join(base, "d")
	must(t, os.Mkdir(dir, 0o700))
	oldEuid := euid
	euid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { euid = oldEuid })
	if _, err := listenAdmin(filepath.Join(dir, "a.sock")); err == nil {
		t.Fatal("a directory of another uid was accepted")
	}
	must(t, os.Chmod(dir, 0o700|os.ModeSticky))
	ln, err := listenAdmin(filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatalf("a sticky directory was refused: %v", err)
	}
	ln.Close()
}

// A directory that changes between the check and the bind is refused.
func TestListenAdminRechecksTheDirectory(t *testing.T) {
	base, err := os.MkdirTemp("", "re")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	dir := filepath.Join(base, "d")
	must(t, os.Mkdir(dir, 0o700))
	afterListen = func() {
		must(t, os.Rename(dir, filepath.Join(base, "moved")))
		must(t, os.Mkdir(dir, 0o700))
	}
	t.Cleanup(func() { afterListen = nil })
	if ln, err := listenAdmin(filepath.Join(dir, "a.sock")); err == nil {
		ln.Close()
		t.Fatal("a swapped directory was accepted")
	}
}

// ctl refuses a socket that another user owns, and a path that is not a socket.
func TestCtlRefusesAForeignSocket(t *testing.T) {
	ctl, _ := newAdminRig(t, nil)
	if code, out := ctl("status"); code != 0 {
		t.Fatalf("own socket: %d %s", code, out)
	}
	oldEuid := euid
	euid = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { euid = oldEuid })
	code, out := ctl("status")
	lines := jsonLines(t, out)
	if code != 1 || len(lines) != 1 || !strings.Contains(lines[0]["error"].(string), "owned by uid") {
		t.Fatalf("foreign socket: %d %q", code, out)
	}
}

// bindFixture binds dev-cell-1 and serves the admin socket of that plane.
func bindFixture(t *testing.T, f *fixture) (func(args ...string) (int, string), *mgmt.Plane) {
	t.Helper()
	plane := seedBoundState(t, f)
	sock := filepath.Join(f.sockDir, "b.sock")
	ln, err := listenAdmin(sock)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go serveAdmin(ctx, ln, mgmt.NewAdminHandler(plane, func(context.Context, ed25519.PublicKey) error { return nil }))
	return func(args ...string) (int, string) {
		var out bytes.Buffer
		code := execute(ctx, append([]string{"ctl", "--socket", sock}, args...), &out, f.deps())
		return code, out.String()
	}, plane
}

// requestCell asks for dev-cell-1 through the portal, as the cell fixtures of the catalog need.
func requestCell(t *testing.T, plane *mgmt.Plane) {
	t.Helper()
	_, err := plane.PortalRequest(t.Context(), []string{"dev-cell-1"}, strings.Repeat("a", 64))
	must(t, err)
}

// seedRequestedState leaves a state with dev-cell-1 requested and not bound in the data directory
// of f, where a serve then finds it.
func seedRequestedState(t *testing.T, f *fixture) {
	t.Helper()
	in, err := mgmt.LoadIntent(f.args["intent"])
	must(t, err)
	plane, err := mgmt.NewPlane(mgmt.Config{
		AssumeReport: true, Intent: in, KeyPath: filepath.Join(f.dir, "data", "ed25519.key"), Keys: stubKeys{},
		Store: &mgmt.FileStore{Path: filepath.Join(f.dir, "data", "state.json")},
	})
	must(t, err)
	requestCell(t, plane)
}

// seedBoundState binds dev-cell-1 with a token that a stub key source accepts, and leaves the state
// and the signing key in the data directory of f, where a serve then finds a record.
func seedBoundState(t *testing.T, f *fixture) *mgmt.Plane {
	t.Helper()
	signer := kubetoken.NewSigner(t, "kid-1", jose.ES256)
	in, err := mgmt.LoadIntent(f.args["intent"])
	must(t, err)
	plane, err := mgmt.NewPlane(mgmt.Config{
		AssumeReport: true, Intent: in, KeyPath: filepath.Join(f.dir, "data", "ed25519.key"), Keys: signerKeys{signer},
		Store: &mgmt.FileStore{Path: filepath.Join(f.dir, "data", "state.json")}, StatePath: filepath.Join(f.dir, "data", "state.json"),
	})
	must(t, err)
	requestCell(t, plane)
	nonce, err := plane.Nonce("dev-cell-1")
	must(t, err)
	tok := signer.Token(t, kubetoken.Claims{
		Issuer: "https://dev-cell-1.test", Namespace: "cell-identity-system", ServiceAccount: "celld", PodName: "celld-0", PodUID: "uid",
		NodeName: "n", Audience: []string{mgmtapi.BindAudience("dev-cell-1", nonce.Nonce)}, IssuedAt: time.Now(),
	})
	if resp, err := plane.Bind(t.Context(), "dev-cell-1", mgmtapi.BindRequest{Nonce: nonce.Nonce, Token: tok}); err != nil || resp.Status != mgmtapi.StatusBound {
		t.Fatalf("bind: %+v %v", resp, err)
	}
	return plane
}

type signerKeys struct{ s *kubetoken.Signer }

func (k signerKeys) Keys(_ context.Context, cell string) (mgmtapi.ClusterKeys, error) {
	return mgmtapi.ClusterKeys{Name: cell, Issuer: "https://" + cell + ".test", JWKS: k.s.JWKS()}, nil
}

func ctlLine(t *testing.T, ctl func(...string) (int, string), args ...string) map[string]any {
	t.Helper()
	code, out := ctl(args...)
	if code != 0 || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("ctl %v: exit %d output %q", args, code, out)
	}
	var m map[string]any
	must(t, json.Unmarshal([]byte(out), &m))
	return m
}

func TestOpCommandsPrintOneLine(t *testing.T) {
	ctl, plane := bindFixture(t, newFixture(t))
	created := ctlLine(t, ctl, "op", "create", "--cell", "dev-cell-1", "--line", "hello world", "--ttl", "5m")
	id, _ := created["id"].(string)
	if len(id) != 32 || created["cell"] != "dev-cell-1" || created["state"] != "open" || created["served"] != true || created["envelope"] == nil {
		t.Fatalf("create %v", created)
	}
	// get takes the ID as an argument or as a flag, and shows the same op.
	for _, args := range [][]string{{"op", "get", id}, {"op", "get", "--id", id}} {
		got := ctlLine(t, ctl, args...)
		if got["id"] != id || got["state"] != "open" || got["cell"] != "dev-cell-1" || got["kind"] != "demo.append" || got["envelope"] == nil {
			t.Fatalf("get %v: %v", args, got)
		}
	}
	list := ctlLine(t, ctl, "op", "list", "--cell", "dev-cell-1")
	if ops, _ := list["ops"].([]any); len(ops) != 1 || ops[0].(map[string]any)["id"] != id || ops[0].(map[string]any)["envelope"] != nil {
		t.Fatalf("list %v", list)
	}
	if all := ctlLine(t, ctl, "op", "list"); len(all["ops"].([]any)) != 1 {
		t.Fatalf("list of all %v", all)
	}
	// An op that has not expired does not close, and the error is one line with a reason.
	code, out := ctl("op", "close", id)
	lines := jsonLines(t, out)
	if code != 1 || len(lines) != 1 || lines[0]["reason"] != "operation_not_expired" {
		t.Fatalf("close of an open op: exit %d output %q", code, out)
	}
	code, out = ctl("op", "get", strings.Repeat("0", 32))
	lines = jsonLines(t, out)
	if code != 1 || len(lines) != 1 || lines[0]["reason"] != "operation_unknown" {
		t.Fatalf("get of an unknown op: exit %d output %q", code, out)
	}
	code, out = ctl("op", "create", "--cell", "dev-cell-1", "--line", "x", "--ttl", "soon")
	if lines = jsonLines(t, out); code != 1 || len(lines) != 1 {
		t.Fatalf("create with a bad ttl: exit %d output %q", code, out)
	}
	code, out = ctl("op", "create", "--cell", "dev-cell-1", "--line", "x\ny")
	if lines = jsonLines(t, out); code != 1 || len(lines) != 1 || lines[0]["reason"] != "payload_invalid" {
		t.Fatalf("create with a control character: exit %d output %q", code, out)
	}
	if got := len(plane.OpenOps().Ops); got != 1 {
		t.Fatalf("%d served ops, want 1", got)
	}
}

// ctl op sign records and signs an op, and OpenOps never serves it.
func TestCtlOpSignNotServed(t *testing.T) {
	ctl, plane := bindFixture(t, newFixture(t))
	signed := ctlLine(t, ctl, "op", "sign", "--cell", "dev-cell-1", "--line", "forged by a test")
	id, _ := signed["id"].(string)
	if len(id) != 32 || signed["served"] != false || signed["envelope"] == nil {
		t.Fatalf("sign %v", signed)
	}
	if got := len(plane.OpenOps().Ops); got != 0 {
		t.Fatalf("a signed op was served: %d ops", got)
	}
	got := ctlLine(t, ctl, "op", "get", id)
	if got["served"] != false || got["state"] != "open" {
		t.Fatalf("get of a signed op %v", got)
	}
	// The envelope that sign prints is the one that get prints, and it verifies under the signing key.
	env, err := json.Marshal(signed["envelope"])
	must(t, err)
	genv, _ := json.Marshal(got["envelope"])
	if !bytes.Equal(env, genv) {
		t.Fatalf("sign and get print different envelopes:\n%s\n%s", env, genv)
	}
	if _, _, err := op.Verify(env, []ed25519.PublicKey{plane.PublicKey()}); err != nil {
		t.Fatalf("the envelope does not verify under the signing key: %v", err)
	}
	// create serves.
	ctlLine(t, ctl, "op", "create", "--cell", "dev-cell-1", "--line", "served")
	if got := len(plane.OpenOps().Ops); got != 1 {
		t.Fatalf("%d served ops after create, want 1", got)
	}
}

func TestRotateKeyStageThenCommit(t *testing.T) {
	var mu sync.Mutex
	var published []ed25519.PublicKey
	ctl, plane := newAdminRig(t, func(_ context.Context, pub ed25519.PublicKey) error {
		mu.Lock()
		defer mu.Unlock()
		published = append(published, pub)
		return nil
	})
	old := plane.PublicKey()
	staged := ctlLine(t, ctl, "rotate-key", "--stage")
	next, ok := plane.StagedPublicKey()
	if !ok || staged["staged"] != true || staged["next.pub"] != base64.StdEncoding.EncodeToString(next) || !plane.PublicKey().Equal(old) {
		t.Fatalf("stage %v, staged %v", staged, ok)
	}
	if code, out := ctl("--expect-seq", "0", "rotate-key", "--commit"); code != 1 || jsonLines(t, out)[0]["reason"] != "conflict" {
		t.Fatalf("stale commit: %d %q", code, out)
	}
	if !plane.PublicKey().Equal(old) {
		t.Fatal("a stale commit rotated")
	}
	committed := ctlLine(t, ctl, "rotate-key", "--commit")
	if committed["spec.pub"] != base64.StdEncoding.EncodeToString(next) || !plane.PublicKey().Equal(next) {
		t.Fatalf("commit %v", committed)
	}
	if code, out := ctl("rotate-key", "--commit"); code != 1 || jsonLines(t, out)[0]["reason"] != "not_staged" {
		t.Fatalf("a second commit: %d %q", code, out)
	}
	mu.Lock()
	n := len(published)
	mu.Unlock()
	if n != 2 {
		t.Fatalf("%d publishes, want 2", n)
	}
}

// The bare rotate-key is the emergency rotation of M4: the same answer, and a staged key goes.
func TestCtlBareRotateKeyIsEmergency(t *testing.T) {
	ctl, plane := newAdminRig(t, func(context.Context, ed25519.PublicKey) error { return nil })
	old := plane.PublicKey()
	got := ctlLine(t, ctl, "rotate-key")
	if got["spec.pub"] != base64.StdEncoding.EncodeToString(plane.PublicKey()) || plane.PublicKey().Equal(old) || got["signed"] == nil || got["seq"] == nil || len(got) != 3 {
		t.Fatalf("bare rotate-key: %v", got)
	}
	ctlLine(t, ctl, "rotate-key", "--stage")
	staged, _ := plane.StagedPublicKey()
	em := ctlLine(t, ctl, "rotate-key", "--emergency")
	if _, ok := plane.StagedPublicKey(); ok || em["spec.pub"] == base64.StdEncoding.EncodeToString(staged) || len(em) != 3 {
		t.Fatalf("emergency rotate-key: %v", em)
	}
	ctlLine(t, ctl, "rotate-key", "--stage")
	if bare := ctlLine(t, ctl, "rotate-key"); len(bare) != 3 {
		t.Fatalf("bare rotate-key after a stage: %v", bare)
	}
	if _, ok := plane.StagedPublicKey(); ok {
		t.Fatal("the bare rotate-key left a staged key")
	}
}

const twoCellIntent = `{"env":"dev","bindSubject":{"namespace":"cell-identity-system","serviceAccount":"celld"},"cells":[` +
	`{"name":"dev-cell-1","subjects":[{"namespace":"cell-identity-system","serviceAccount":"celld"}],"cluster":{"podSubnet":"10.20.0.0/16","serviceSubnet":"10.21.0.0/16","issuer":"https://dev-cell-1.test"}},` +
	`{"name":"dev-cell-2","subjects":[{"namespace":"cell-identity-system","serviceAccount":"celld"}],"cluster":{"podSubnet":"10.22.0.0/16","serviceSubnet":"10.23.0.0/16","issuer":"https://dev-cell-2.test"}}]}`

// portalRig serves the admin socket of a plane with two cells and no request. ctl runs a command
// with the given text on standard input.
type portalRig struct {
	plane *mgmt.Plane
	ctl   func(stdin string, args ...string) (int, string)
}

func newPortalRig(t *testing.T) *portalRig {
	t.Helper()
	f := newFixture(t)
	must(t, os.WriteFile(f.args["intent"], []byte(twoCellIntent), 0o600))
	in, err := mgmt.LoadIntent(f.args["intent"])
	must(t, err)
	plane, err := mgmt.NewPlane(mgmt.Config{
		AssumeReport: true, Intent: in, KeyPath: filepath.Join(f.dir, "data", "ed25519.key"), Keys: stubKeys{},
		Store: &mgmt.FileStore{Path: filepath.Join(f.dir, "data", "state.json")},
	})
	must(t, err)
	sock := filepath.Join(f.sockDir, "c.sock")
	ln, err := listenAdmin(sock)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go serveAdmin(ctx, ln, mgmt.NewAdminHandler(plane, nil))
	return &portalRig{plane: plane, ctl: func(stdin string, args ...string) (int, string) {
		var out bytes.Buffer
		d := f.deps()
		d.stdin = strings.NewReader(stdin)
		code := execute(ctx, append([]string{"ctl", "--socket", sock}, args...), &out, d)
		return code, out.String()
	}}
}

func TestPortalCommandsPrintOneLine(t *testing.T) {
	r := newPortalRig(t)
	digest := strings.Repeat("a", 64)
	oneLine := func(args ...string) map[string]any {
		t.Helper()
		code, out := r.ctl("", args...)
		if code != 0 || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
			t.Fatalf("ctl %v: exit %d output %q", args, code, out)
		}
		var m map[string]any
		must(t, json.Unmarshal([]byte(out), &m))
		return m
	}
	stepIDs := func(m map[string]any) []string {
		var ids []string
		for _, s := range m["steps"].([]any) {
			ids = append(ids, s.(map[string]any)["stepID"].(string))
		}
		return ids
	}

	// Two --cell values request both cells in one commit.
	before := r.plane.Status().Signed
	res := oneLine("portal", "request", "--cell", "dev-cell-1", "--cell", "dev-cell-2", "--bootstrap-sha256", digest)
	first := stepIDs(res)
	if len(first) != 2 || res["requestId"] == "" || len(res["alreadyRequested"].([]any)) != 0 {
		t.Fatalf("request %v", res)
	}
	if now := r.plane.Status().Signed; now.Counter != before.Counter+1 {
		t.Fatalf("two cells took %d commits", now.Counter-before.Counter)
	}
	again := oneLine("portal", "request", "--cell", "dev-cell-1", "--cell", "dev-cell-2", "--bootstrap-sha256", digest)
	if len(stepIDs(again)) != 0 || len(again["alreadyRequested"].([]any)) != 2 {
		t.Fatalf("second request %v", again)
	}
	retried := oneLine("portal", "retry", "--cell", "dev-cell-1", "--bootstrap-sha256", digest)
	if ids := stepIDs(retried); len(ids) != 1 || ids[0] == first[0] {
		t.Fatalf("retry %v", retried)
	}
	oneLine("portal", "cancel", "--cell", "dev-cell-2")
	oneLine("portal", "withdraw", "--cell", "dev-cell-1", "--cell", "dev-cell-2")
	if rr := oneLine("status")["cells"].([]any); rr[0].(map[string]any)["requested"] != false || rr[1].(map[string]any)["requested"] != false {
		t.Fatalf("withdraw left a request: %v", rr)
	}
}

func TestPortalUsageErrors(t *testing.T) {
	r := newPortalRig(t)
	digest := strings.Repeat("a", 64)
	for name, args := range map[string][]string{
		"portal_alone":              {"portal"},
		"portal_unknown":            {"portal", "nope"},
		"request_without_cell":      {"portal", "request", "--bootstrap-sha256", digest},
		"request_without_digest":    {"portal", "request", "--cell", "dev-cell-1"},
		"withdraw_without_cell":     {"portal", "withdraw"},
		"withdraw_with_digest":      {"portal", "withdraw", "--cell", "dev-cell-1", "--bootstrap-sha256", digest},
		"cancel_with_digest":        {"portal", "cancel", "--cell", "dev-cell-1", "--bootstrap-sha256", digest},
		"cancel_two_cells":          {"portal", "cancel", "--cell", "dev-cell-1", "--cell", "dev-cell-2"},
		"retry_two_cells":           {"portal", "retry", "--cell", "dev-cell-1", "--cell", "dev-cell-2", "--bootstrap-sha256", digest},
		"recreate_two_cells":        {"portal", "recreate", "--cell", "dev-cell-1", "--cell", "dev-cell-2", "--bootstrap-sha256", digest},
		"retry_without_digest":      {"portal", "retry", "--cell", "dev-cell-1"},
		"keys_two_cells":            {"keys", "--cell", "dev-cell-1", "--cell", "dev-cell-2"},
		"op_list_two_cells":         {"op", "list", "--cell", "dev-cell-1", "--cell", "dev-cell-2"},
		"portal_expect_seq":         {"--expect-seq", "1", "portal", "cancel", "--cell", "dev-cell-1"},
		"portal_positional":         {"portal", "cancel", "dev-cell-1"},
		"portal_line_flag":          {"portal", "cancel", "--cell", "dev-cell-1", "--line", "x"},
		"digest_on_status":          {"status", "--bootstrap-sha256", digest},
		"digest_on_op_create":       {"op", "create", "--cell", "dev-cell-1", "--line", "x", "--bootstrap-sha256", digest},
		"step_alone":                {"step"},
		"step_unknown":              {"step", "nope"},
		"step_sign_with_cell":       {"step", "sign", "--cell", "dev-cell-1"},
		"step_sign_expect_seq":      {"--expect-seq", "1", "step", "sign"},
		"step_sign_stdin_too_large": {"step", "sign"},
	} {
		stdin := ""
		if name == "step_sign_stdin_too_large" {
			stdin = strings.Repeat(" ", maxStepInput+1)
		}
		code, out := r.ctl(stdin, args...)
		if lines := jsonLines(t, out); code != 2 || len(lines) != 1 || lines[0]["level"] != "ERROR" {
			t.Errorf("%s: exit %d output %q, want exit 2 and one error line", name, code, out)
		}
	}
	if st := r.plane.Status(); len(st.Cells) != 2 || st.Cells[0].Requested || st.Cells[1].Requested {
		t.Fatal("a usage error reached the plane")
	}
}

func TestPortalRefusalJSON(t *testing.T) {
	r := newPortalRig(t)
	digest := strings.Repeat("a", 64)
	nine := []string{"portal", "request", "--bootstrap-sha256", digest}
	for range 9 {
		nine = append(nine, "--cell", "dev-cell-1")
	}
	for name, tc := range map[string]struct {
		args   []string
		reason string
	}{
		"unknown_cell":         {[]string{"portal", "request", "--cell", "nope", "--bootstrap-sha256", digest}, mgmtapi.ReasonCellUnknown},
		"bad_digest":           {[]string{"portal", "request", "--cell", "dev-cell-1", "--bootstrap-sha256", "short"}, mgmtapi.ReasonBootstrapInvalid},
		"too_many_cells":       {nine, mgmtapi.ReasonTooManyCells},
		"retry_not_requested":  {[]string{"portal", "retry", "--cell", "dev-cell-1", "--bootstrap-sha256", digest}, mgmtapi.ReasonNoStep},
		"recreate_unrequested": {[]string{"portal", "recreate", "--cell", "dev-cell-1", "--bootstrap-sha256", digest}, mgmtapi.ReasonNotRequested},
		"cancel_no_step":       {[]string{"portal", "cancel", "--cell", "dev-cell-1"}, mgmtapi.ReasonNoStep},
		"withdraw_unknown":     {[]string{"portal", "withdraw", "--cell", "nope"}, mgmtapi.ReasonCellUnknown},
	} {
		code, out := r.ctl("", tc.args...)
		lines := jsonLines(t, out)
		if code != 1 || len(lines) != 1 || lines[0]["level"] != "ERROR" || lines[0]["reason"] != tc.reason || lines[0]["error"] == "" || lines[0]["error"] == nil {
			t.Errorf("%s: exit %d output %q, want exit 1 and reason %q", name, code, out, tc.reason)
		}
	}
	if st := r.plane.Status(); st.Cells[0].Requested || st.Cells[1].Requested {
		t.Fatal("a refusal changed the state")
	}
}

func TestCtlStepSignNotServed(t *testing.T) {
	r := newPortalRig(t)
	now := time.Now().UTC().Truncate(time.Second)
	body := step.Step{
		Env: "dev", Cell: "dev-cell-1", Kind: step.KindCellCreate, Version: 1, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
		Cluster:         step.ClusterRef{PodSubnet: "10.20.0.0/16", ServiceSubnet: "10.21.0.0/16", Issuer: "https://dev-cell-1.test"},
		BootstrapSHA256: step.TestDigest,
	}
	enc := func(s step.Step) string { b, err := json.Marshal(s); must(t, err); return string(b) }
	spec0, status0 := r.plane.Spec(), r.plane.Status()

	code, out := r.ctl(enc(body), "step", "sign")
	if code != 0 || strings.Count(out, "\n") != 1 {
		t.Fatalf("sign: exit %d output %q", code, out)
	}
	got, _, err := step.Verify([]byte(strings.TrimSpace(out)), []ed25519.PublicKey{r.plane.PublicKey()})
	if err != nil || got.Cell != "dev-cell-1" || got.ID == "" || got.BootstrapSHA256 != step.TestDigest {
		t.Fatalf("envelope: %+v %v", got, err)
	}
	if after := r.plane.Status(); after.Seq != status0.Seq || after.Signed != status0.Signed || after.Cells[0].Requested || after.Cells[0].Step != nil {
		t.Fatalf("step sign recorded something: %+v", after)
	}
	if now := r.plane.Spec(); string(now.Spec) != string(spec0.Spec) || len(now.Steps) != 0 {
		t.Fatal("step sign changed the served spec")
	}

	other := body
	other.BootstrapSHA256 = strings.Repeat("a", 64)
	for name, tc := range map[string]struct {
		stdin  string
		code   int
		reason string
	}{
		"other_digest":  {enc(other), 1, mgmtapi.ReasonTestDigestOnly},
		"empty_input":   {"", 1, "body_invalid"},
		"unknown_field": {strings.Replace(enc(body), `{`, `{"force":true,`, 1), 1, "body_invalid"},
		"bad_cell":      {strings.Replace(enc(body), `dev-cell-1`, `Not A Cell`, 1), 1, "body_invalid"},
	} {
		code, out := r.ctl(tc.stdin, "step", "sign")
		lines := jsonLines(t, out)
		if code != tc.code || len(lines) != 1 || lines[0]["level"] != "ERROR" || lines[0]["reason"] != tc.reason {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
	// A body of exactly 16 KiB is read whole.
	if code, out := r.ctl(enc(body)+strings.Repeat(" ", maxStepInput-len(enc(body))), "step", "sign"); code != 0 {
		t.Fatalf("16 KiB: exit %d output %q", code, out)
	}
}

// bundleCtl serves the admin socket of a plane with dev-cell-1 bound. ctl runs a command with the
// given text on standard input.
func bundleCtl(t *testing.T) (func(stdin string, args ...string) (int, string), *mgmt.Plane) {
	t.Helper()
	f := newFixture(t)
	plane := seedBoundState(t, f)
	sock := filepath.Join(f.sockDir, "d.sock")
	ln, err := listenAdmin(sock)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go serveAdmin(ctx, ln, mgmt.NewAdminHandler(plane, nil))
	return func(stdin string, args ...string) (int, string) {
		var out bytes.Buffer
		d := f.deps()
		d.stdin = strings.NewReader(stdin)
		code := execute(ctx, append([]string{"ctl", "--socket", sock}, args...), &out, d)
		return code, out.String()
	}, plane
}

const bundleComponents = `[{"name":"apps-sample","wave":10,"namespace":"apps-sample","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},{"name":"argocd","wave":-5,"namespace":"argocd","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]`

func jsonLine(t *testing.T, out string) map[string]any {
	t.Helper()
	if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("output %q is not one line", out)
	}
	var m map[string]any
	must(t, json.Unmarshal([]byte(out), &m))
	return m
}

func TestCtlBundleSign(t *testing.T) {
	ctl, plane := bundleCtl(t)
	code, out := ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1", "--ttl", "5m")
	if code != 0 {
		t.Fatalf("sign: exit %d output %q", code, out)
	}
	m := jsonLine(t, out)
	opID, _ := m["opId"].(string)
	if len(opID) != 32 || m["envelope"] == nil || m["sigstoreBundle"] == nil || m["rootDigest"] == nil || m["contentSHA256"] == nil {
		t.Fatalf("answer %v", m)
	}
	if v, _ := m["version"].(map[string]any); v["counter"] != float64(1) || v["epoch"] != float64(1) {
		t.Fatalf("version %v", m["version"])
	}
	sb, _ := m["sigstoreBundle"].(map[string]any)
	if sb["mediaType"] != "application/vnd.dev.sigstore.bundle.v0.3+json" || sb["dsseEnvelope"] == nil {
		t.Fatalf("cosign bundle %v", sb)
	}
	if got := len(plane.OpenOps().Ops); got != 1 {
		t.Fatalf("%d served ops", got)
	}
	// A second served set is refused while the first is open, and the refusal is one line with a reason.
	code, out = ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1")
	lines := jsonLines(t, out)
	if code != 1 || len(lines) != 1 || lines[0]["reason"] != "bundle_open" {
		t.Fatalf("second sign: exit %d output %q", code, out)
	}
	// --no-serve signs and never offers.
	code, out = ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1", "--no-serve")
	if code != 0 || jsonLine(t, out)["version"].(map[string]any)["counter"] != float64(2) {
		t.Fatalf("no-serve: exit %d output %q", code, out)
	}
	if got := len(plane.OpenOps().Ops); got != 1 {
		t.Fatalf("%d served ops after --no-serve", got)
	}
	// The control plane takes a set too, and it stays out of the ops.
	cp := `[` + cpBundleComponents + `]`
	code, out = ctl(cp, "bundle", "sign", "--target", "dev-cp")
	if code != 0 || len(plane.OpenOps().Ops) != 1 || len(plane.OpenOps().PlaneBundle) == 0 {
		t.Fatalf("control plane: exit %d output %q", code, out)
	}
	for name, tc := range map[string]struct {
		stdin  string
		args   []string
		code   int
		reason string
	}{
		"no target":     {bundleComponents, []string{"bundle", "sign"}, 2, ""},
		"unknown":       {bundleComponents, []string{"bundle", "sign", "--target", "dev-cell-9"}, 1, "payload_invalid"},
		"empty input":   {"", []string{"bundle", "sign", "--target", "dev-cell-1", "--no-serve"}, 1, "body_invalid"},
		"not a list":    {`{"name":"x"}`, []string{"bundle", "sign", "--target", "dev-cell-1", "--no-serve"}, 1, "body_invalid"},
		"bad set":       {`[]`, []string{"bundle", "sign", "--target", "dev-cell-1", "--no-serve"}, 1, "payload_invalid"},
		"bad ttl":       {bundleComponents, []string{"bundle", "sign", "--target", "dev-cell-1", "--no-serve", "--ttl", "soon"}, 1, "ttl_invalid"},
		"line flag":     {bundleComponents, []string{"bundle", "sign", "--target", "dev-cell-1", "--line", "x"}, 2, ""},
		"get with ttl":  {"", []string{"bundle", "get", "--target", "dev-cell-1", "--ttl", "5m"}, 2, ""},
		"missing verb":  {"", []string{"bundle"}, 2, ""},
		"unknown verb":  {"", []string{"bundle", "list", "--target", "dev-cell-1"}, 2, ""},
		"positional":    {"", []string{"bundle", "get", "dev-cell-1"}, 2, ""},
		"unknown query": {"", []string{"bundle", "get", "--target", "dev-cell-9"}, 1, "bundle_unknown"},
	} {
		code, out := ctl(tc.stdin, tc.args...)
		if code != tc.code {
			t.Errorf("%s: exit %d output %q", name, code, out)
			continue
		}
		if tc.reason != "" {
			if lines := jsonLines(t, out); len(lines) != 1 || lines[0]["reason"] != tc.reason {
				t.Errorf("%s: output %q", name, out)
			}
		}
	}
}

const cpBundleComponents = `{"name":"argocd","wave":-5,"namespace":"argocd","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},{"name":"spire-server","wave":5,"namespace":"spire-system","digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}`

func TestCtlBundleGet(t *testing.T) {
	ctl, _ := bundleCtl(t)
	if code, out := ctl("", "bundle", "get", "--target", "dev-cell-1"); code != 1 || jsonLines(t, out)[0]["reason"] != "bundle_unknown" {
		t.Fatalf("get before a set: exit %d output %q", code, out)
	}
	code, out := ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1")
	if code != 0 {
		t.Fatalf("sign: %d %q", code, out)
	}
	signed := jsonLine(t, out)
	code, out = ctl("", "bundle", "get", "--target", "dev-cell-1")
	if code != 0 {
		t.Fatalf("get: %d %q", code, out)
	}
	got := jsonLine(t, out)
	if got["opId"] != signed["opId"] || got["rootDigest"] != signed["rootDigest"] || got["contentSHA256"] != signed["contentSHA256"] || got["served"] != true || got["result"] != nil {
		t.Fatalf("get %v, sign %v", got, signed)
	}
	if comps, _ := got["components"].([]any); len(comps) != 2 {
		t.Fatalf("components %v", got["components"])
	}
	// status shows the set under the cell.
	code, out = ctl("", "status")
	st := jsonLine(t, out)
	cells, _ := st["cells"].([]any)
	if code != 0 || len(cells) == 0 || cells[0].(map[string]any)["bundle"] == nil {
		t.Fatalf("status %q", out)
	}
}

func TestCtlBundleCosign(t *testing.T) {
	ctl, plane := bundleCtl(t)
	if code, out := ctl("", "bundle", "cosign", "--target", "dev-cell-1"); code != 1 || jsonLines(t, out)[0]["reason"] != "bundle_unknown" {
		t.Fatalf("cosign before a set: exit %d output %q", code, out)
	}
	code, out := ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1")
	if code != 0 {
		t.Fatalf("sign: %d %q", code, out)
	}
	signed := jsonLine(t, out)
	if _, err := plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, out = ctl("", "bundle", "cosign", "--target", "dev-cell-1")
	if code != 0 {
		t.Fatalf("cosign: %d %q", code, out)
	}
	got := jsonLine(t, out)
	if got["opId"] != signed["opId"] || got["rootDigest"] != signed["rootDigest"] || got["envelope"] == nil || got["sigstoreBundle"] == nil {
		t.Fatalf("cosign %v, sign %v", got, signed)
	}
	oldBundle, _ := json.Marshal(signed["sigstoreBundle"])
	newBundle, _ := json.Marshal(got["sigstoreBundle"])
	if bytes.Equal(oldBundle, newBundle) {
		t.Fatal("the cosign bundle did not change after the rotation")
	}
	for name, args := range map[string][]string{
		"no target": {"bundle", "cosign"},
		"ttl":       {"bundle", "cosign", "--target", "dev-cell-1", "--ttl", "5m"},
	} {
		if code, out := ctl("", args...); code != 2 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
}

// connect gives the plane the report of its signed revision, as envd sends it.
func connect(plane *mgmt.Plane) {
	plane.Report(mgmtapi.StatusReport{Applied: plane.Status().Signed})
}

func revisionOf(t *testing.T, m map[string]any) spec.Revision {
	t.Helper()
	b, err := json.Marshal(m["revision"])
	must(t, err)
	var r spec.Revision
	must(t, json.Unmarshal(b, &r))
	return r
}

func TestCtlRevoke(t *testing.T) {
	ctl, plane := bindFixture(t, newFixture(t))
	connect(plane)
	before := plane.Status().Signed
	m := ctlLine(t, ctl, "revoke", "--cell", "dev-cell-1")
	got := revisionOf(t, m)
	if m["cell"] != "dev-cell-1" || m["queued"] != false || m["already"] != false || got.Epoch != before.Epoch || got.Counter != before.Counter+1 {
		t.Fatalf("revoke: %v", m)
	}
	if m := ctlLine(t, ctl, "revoke", "--cell", "dev-cell-1"); m["already"] != true || revisionOf(t, m) != got {
		t.Fatalf("revoke again: %v", m)
	}
	st := ctlLine(t, ctl, "status")
	mirror, _ := st["revocations"].([]any)
	pending, _ := st["pendingRevokes"].([]any)
	if len(mirror) != 1 || mirror[0].(map[string]any)["source"] != "admin" || pending == nil || len(pending) != 0 {
		t.Fatalf("status revocations %v, pending %v", st["revocations"], st["pendingRevokes"])
	}
	code, out := ctl("revoke", "--cell", "dev-cell-9")
	if lines := jsonLines(t, out); code != 1 || len(lines) != 1 || lines[0]["reason"] != "not_bound" {
		t.Fatalf("revoke of an unknown cell: %d %q", code, out)
	}
	for name, args := range map[string][]string{
		"no_cell": {"revoke"}, "two_cells": {"revoke", "--cell", "a", "--cell", "b"},
		"other_flag": {"revoke", "--cell", "dev-cell-1", "--revision", "1"}, "expect_seq": {"--expect-seq", "1", "revoke", "--cell", "dev-cell-1"},
	} {
		if code, out := ctl(args...); code != 2 || len(jsonLines(t, out)) != 1 {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
}

func TestCtlUnrevoke(t *testing.T) {
	ctl, plane := bindFixture(t, newFixture(t))
	connect(plane)
	code, out := ctl("unrevoke", "--cell", "dev-cell-1")
	if lines := jsonLines(t, out); code != 1 || len(lines) != 1 || lines[0]["reason"] != "not_revoked" {
		t.Fatalf("unrevoke of a cell that is not revoked: %d %q", code, out)
	}
	ctlLine(t, ctl, "revoke", "--cell", "dev-cell-1")
	code, out = ctl("unrevoke", "--cell", "dev-cell-1")
	if lines := jsonLines(t, out); code != 1 || len(lines) != 1 || lines[0]["reason"] != "not_connected" {
		t.Fatalf("unrevoke before envd applied the revoke: %d %q", code, out)
	}
	connect(plane)
	before := plane.Status().Signed
	m := ctlLine(t, ctl, "unrevoke", "--cell", "dev-cell-1")
	if got := revisionOf(t, m); m["cell"] != "dev-cell-1" || m["queued"] != false || got.Counter != before.Counter+1 {
		t.Fatalf("unrevoke: %v", m)
	}
	for _, c := range plane.Status().Cells {
		if c.Name == "dev-cell-1" && c.Revoked {
			t.Fatal("the cell is still revoked")
		}
	}
	if code, out := ctl("unrevoke"); code != 2 || len(jsonLines(t, out)) != 1 {
		t.Fatalf("unrevoke without --cell: exit %d output %q", code, out)
	}
}

// ctlApproval returns the base64 signature that k makes over the attestation in env.
func ctlApproval(t *testing.T, env any, k ctlApprover) string {
	t.Helper()
	raw, err := json.Marshal(env)
	must(t, err)
	signed, err := record.AddSignature(raw, bundle.PayloadType, k.id, k.priv)
	must(t, err)
	_, sigs, err := record.Signatures(signed, bundle.PayloadType)
	must(t, err)
	return base64.StdEncoding.EncodeToString(sigs[len(sigs)-1].Sig)
}

func TestCtlBundleApproveServe(t *testing.T) {
	ctl, plane := bundleCtl(t)
	keys := ctlApprovers(t)
	if code, out := ctl(ctlGenesis(t, keys), "approvers", "init"); code != 0 {
		t.Fatalf("init: exit %d output %q", code, out)
	}
	code, out := ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1", "--author", "gate-m10", "--raise-floor")
	m := jsonLine(t, out)
	if code != 0 || m["pending"] != true || m["opId"] != "" || len(plane.OpenOps().Ops) != 0 {
		t.Fatalf("sign: exit %d output %q", code, out)
	}
	code, out = ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1")
	if lines := jsonLines(t, out); code != 1 || lines[0]["reason"] != "payload_invalid" || lines[0]["error"] != "payload_invalid: author" {
		t.Fatalf("sign with no author: exit %d output %q", code, out)
	}
	code, out = ctl("", "bundle", "pending", "--target", "dev-cell-1")
	pm := jsonLine(t, out)
	if code != 0 || pm["target"] != "dev-cell-1" || pm["author"] != "gate-m10" || pm["floor"] == nil || len(pm["approvals"].([]any)) != 0 {
		t.Fatalf("pending: exit %d output %q", code, out)
	}
	// A set that no approver signed does not serve, and the refusal names the fault.
	code, out = ctl("", "bundle", "serve", "--target", "dev-cell-1")
	if lines := jsonLines(t, out); code != 1 || lines[0]["reason"] != "approval_missing" || lines[0]["error"] != "approval_missing: none" {
		t.Fatalf("serve: exit %d output %q", code, out)
	}
	// The app approver does not serve a platform set, and the platform approver does.
	code, out = ctl(ctlApproval(t, m["envelope"], keys[2])+"\n", "bundle", "approve", "--target", "dev-cell-1", "--id", "approver-c")
	am := jsonLine(t, out)
	if code != 0 || am["served"] == true || len(plane.OpenOps().Ops) != 0 {
		t.Fatalf("approve as app: exit %d output %q", code, out)
	}
	code, out = ctl(ctlApproval(t, m["envelope"], keys[0]), "bundle", "approve", "--target", "dev-cell-1", "--id", "approver-a")
	am = jsonLine(t, out)
	if code != 0 || am["served"] != true || len(am["opId"].(string)) != 32 || len(plane.OpenOps().Ops) != 1 {
		t.Fatalf("approve as platform: exit %d output %q", code, out)
	}
	// A replay of the attestation with its approval is refused while the operation is open.
	envJSON, err := json.Marshal(am["envelope"])
	must(t, err)
	code, out = ctl(string(envJSON), "bundle", "serve", "--target", "dev-cell-1", "--envelope", "-")
	if lines := jsonLines(t, out); code != 1 || lines[0]["reason"] != "bundle_open" {
		t.Fatalf("replay: exit %d output %q", code, out)
	}
	for name, tc := range map[string]struct {
		stdin string
		args  []string
		code  int
	}{
		"approve no id":        {"AAAA", []string{"bundle", "approve", "--target", "dev-cell-1"}, 2},
		"approve not base64":   {"not base64!", []string{"bundle", "approve", "--target", "dev-cell-1", "--id", "approver-a"}, 2},
		"approve no input":     {"", []string{"bundle", "approve", "--target", "dev-cell-1", "--id", "approver-a"}, 2},
		"serve flag on get":    {"", []string{"bundle", "get", "--target", "dev-cell-1", "--force"}, 2},
		"no-check on serve":    {"", []string{"bundle", "serve", "--target", "dev-cell-1", "--no-check"}, 2},
		"envelope not -":       {"", []string{"bundle", "serve", "--target", "dev-cell-1", "--envelope", "x"}, 2},
		"serve nothing":        {"", []string{"bundle", "serve", "--target", "dev-cell-1"}, 1},
		"pending of no target": {"", []string{"bundle", "pending"}, 2},
	} {
		if code, out := ctl(tc.stdin, tc.args...); code != tc.code {
			t.Errorf("%s: exit %d output %q", name, code, out)
		}
	}
}

func TestCtlBundleApproveNoCheckForce(t *testing.T) {
	ctl, plane := bundleCtl(t)
	keys := ctlApprovers(t)
	if code, out := ctl(ctlGenesis(t, keys), "approvers", "init"); code != 0 {
		t.Fatalf("init: exit %d output %q", code, out)
	}
	_, out := ctl(bundleComponents, "bundle", "sign", "--target", "dev-cell-1", "--author", "approver-a")
	m := jsonLine(t, out)
	code, out := ctl(ctlApproval(t, m["envelope"], keys[0]), "bundle", "approve", "--target", "dev-cell-1", "--id", "approver-a", "--no-check")
	if am := jsonLine(t, out); code != 0 || am["served"] == true || len(plane.OpenOps().Ops) != 0 {
		t.Fatalf("no-check: exit %d output %q", code, out)
	}
	code, out = ctl("", "bundle", "serve", "--target", "dev-cell-1", "--force")
	if sm := jsonLine(t, out); code != 0 || len(sm["opId"].(string)) != 32 || len(plane.OpenOps().Ops) != 1 {
		t.Fatalf("force: exit %d output %q", code, out)
	}
}
