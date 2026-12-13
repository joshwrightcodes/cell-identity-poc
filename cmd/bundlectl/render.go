package main

// bundlectl render evaluates the cluster config in a config language (spike of docs/design/config-language.md).
//
//	bundlectl render --target <t> [--backend cue|pkl] [--facts live|lock|<fixture.json>] [--accept <fact>,...]
//	                 [--root <dir>] [--build <dir>] [--out <dir>] [--pkl <path>]
//
// It writes, under --out (default <build>/<target>/render):
//   - bundles/<component>/manifests.yaml for each ported component,
//   - set.json: the components of the Argo CD set, the input of bundle.ComposeRoot,
//   - bootstrap.json: layer 1,
//   - facts.lock.json: every fact that the render read, with its value.
//
//	bundlectl policy [--check] [--root <dir>] [--pkl <path>]
//
// --facts live reads the clusters through the helpers of scripts/lib.sh; lock reads only the lock of the last
// render, so the same config gives the same bytes without a cluster; a path reads a fixture. Before it writes,
// render compares the security facts with the last lock, and stops when one changed, unless --accept names it.
// It prints one JSON object: the target, the backend, the lock digest, the bundles and the time.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	cfgrender "github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/pklrender"
)

type renderFlags struct {
	target, backend, factsFrom, accept, root, build, out, pkl string
}

func cmdRender(ctx context.Context, args []string, out io.Writer) error {
	fset := flag.NewFlagSet("render", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	var f renderFlags
	fset.StringVar(&f.target, "target", "", "cluster to render")
	fset.StringVar(&f.backend, "backend", "cue", "config language: cue or pkl")
	fset.StringVar(&f.factsFrom, "facts", "live", "live, lock, or the path of a fixture")
	fset.StringVar(&f.accept, "accept", "", "security facts that may change, separated by commas")
	fset.StringVar(&f.root, "root", ".", "repository root")
	fset.StringVar(&f.build, "build", "build", "build directory")
	fset.StringVar(&f.out, "out", "", "output directory (default <build>/<target>/render)")
	fset.StringVar(&f.pkl, "pkl", "", "pkl binary (default: pkl on PATH)")
	if err := fset.Parse(args); err != nil {
		return fmt.Errorf("render: %w", err)
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("render takes no arguments, got %q", fset.Args())
	}
	if !labelRE.MatchString(f.target) {
		return fmt.Errorf("render: --target %q is not a cluster name", f.target)
	}
	if f.out == "" {
		f.out = filepath.Join(f.build, f.target, "render")
	}
	lockPath := filepath.Join(f.out, "facts.lock.json")

	backend, err := renderBackend(f)
	if err != nil {
		return err
	}
	if c, ok := backend.(io.Closer); ok {
		defer c.Close()
	}
	prev, err := facts.ReadLock(lockPath)
	havePrev := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("render: last lock: %w", err)
	}
	var src facts.Source
	switch f.factsFrom {
	case "live":
		src = facts.Live{Root: f.root, BuildRoot: f.build}
	case "lock":
		if !havePrev {
			return fmt.Errorf("render: --facts lock needs %s", lockPath)
		}
		src = facts.Replay(prev)
	default:
		fx, err := facts.ReadFixture(f.factsFrom)
		if err != nil {
			return fmt.Errorf("render: fixture: %w", err)
		}
		src = fx
	}

	rec := facts.NewRecorder(src)
	start := time.Now()
	o, err := backend.Render(ctx, f.target, rec)
	elapsed := time.Since(start)
	if err != nil {
		return err
	}
	lock := rec.Lock()
	if havePrev {
		var accept []string
		if f.accept != "" {
			accept = strings.Split(f.accept, ",")
		}
		if err := facts.Gate(prev, lock, accept); err != nil {
			return fmt.Errorf("render of %s: %w", f.target, err)
		}
	}
	if err := writeRender(f.out, o, lock); err != nil {
		return err
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for n := range o.Bundles {
			if !yield(n) {
				return
			}
		}
	})
	return json.NewEncoder(out).Encode(map[string]any{
		"target":  f.target,
		"backend": backend.Name(),
		"facts":   lock.Digest(),
		"bundles": names,
		"ms":      elapsed.Milliseconds(),
	})
}

func renderBackend(f renderFlags) (cfgrender.Backend, error) {
	switch f.backend {
	case "cue":
		return &cuerender.Backend{Dir: filepath.Join(f.root, "config", "cue")}, nil
	case "pkl":
		b, err := pklBackend(f.root, f.pkl)
		if err != nil {
			return nil, fmt.Errorf("render: %w", err)
		}
		return b, nil
	}
	return nil, fmt.Errorf("render: unknown backend %q: cue or pkl", f.backend)
}

func pklBackend(root, bin string) (*pklrender.Backend, error) {
	if bin == "" {
		var err error
		if bin, err = pklrender.Find(); err != nil {
			return nil, fmt.Errorf("no pkl binary: %w", err)
		}
	}
	return &pklrender.Backend{Dir: root, Pkl: bin}, nil
}

// cmdPolicy writes, or with --check compares, internal/bundle/allow.json from config/pkl/policy and apps/. It prints
// {"path": ..., "current": bool}.
func cmdPolicy(ctx context.Context, args []string, out io.Writer) error {
	fset := flag.NewFlagSet("policy", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	root := fset.String("root", ".", "repository root")
	check := fset.Bool("check", false, "fail when the file differs, and write nothing")
	bin := fset.String("pkl", "", "pkl binary (default: pkl on PATH)")
	if err := fset.Parse(args); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("policy takes no arguments, got %q", fset.Args())
	}
	b, err := pklBackend(*root, *bin)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	defer b.Close()
	want, err := b.Policy(ctx)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	path := filepath.Join(*root, filepath.FromSlash(pklrender.AllowPath))
	got, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("policy: %w", err)
	}
	same := string(got) == string(want)
	if *check && !same {
		return fmt.Errorf("policy: %s differs from config/pkl/policy and apps/; run mise run config:policy", pklrender.AllowPath)
	}
	if !same {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{"path": pklrender.AllowPath, "current": same})
}

// writeRender writes the output into a fresh directory next to dir and renames it into place, so a reader sees
// the last whole render or the one before, never a mix.
func writeRender(dir string, o cfgrender.Output, lock facts.Lock) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".render-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	write := func(name string, data []byte) error {
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		return os.WriteFile(p, data, 0o644)
	}
	for name, objs := range o.Bundles {
		data, err := cfgrender.YAML(objs)
		if err != nil {
			return fmt.Errorf("bundle %s: %w", name, err)
		}
		if err := write(filepath.Join("bundles", name, "manifests.yaml"), data); err != nil {
			return err
		}
	}
	for name, v := range map[string]any{"set.json": o.Set, "bootstrap.json": o.Bootstrap} {
		data, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		if err := write(name, append(data, '\n')); err != nil {
			return err
		}
	}
	data, err := lock.Marshal()
	if err != nil {
		return err
	}
	if err := write("facts.lock.json", data); err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.Rename(tmp, dir)
}
