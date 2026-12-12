package main

// bundlectl render evaluates the cluster config in a config language (spike of docs/design/config-language.md).
//
//	bundlectl render --target <t> [--facts live|lock|<fixture.json>] [--accept <fact>,...] [--gate=false]
//	                 [--only <component>,...] [--root <dir>] [--build <dir>] [--out <dir>]
//
// It writes, under --out (default <build>/<target>/render):
//   - bundles/<component>/manifests.yaml for each ported component,
//   - set.json: the components of the Argo CD set, the input of bundle.ComposeRoot,
//   - bootstrap.json: layer 1,
//   - facts.lock.json: every fact that the render read, with its value.
//
// --facts live reads the clusters through the helpers of scripts/lib.sh; lock reads only the lock of the last
// render, so the same config gives the same bytes without a cluster; a path reads a fixture. Before it writes,
// render compares the security facts with the last lock, and stops when one changed, unless --accept names it.
// --gate=false skips that comparison: scripts/hydrate.sh renders through bundlectl, and the rotations change
// security facts on purpose. --only renders only those components of the target, as hydrate selects them; a
// component that config/cue does not port yet renders nothing. --apps=false leaves out the apps of the target, as
// RENDER_APPS=0 does in hydrate.
//
//	bundlectl apps [--check] [--root <dir>]
//
// apps writes config/cue/apps/registry.cue, harness/apps.yaml and internal/bundle/allow.json from the directories
// under apps/, or with --check fails when one of them differs.
// It prints one JSON object: the target, the backend, the lock digest, the bundles and the time.

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	cfgrender "github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

type renderFlags struct {
	target, factsFrom, accept, only, root, build, out string
	gate, apps                                        bool
}

func cmdRender(ctx context.Context, args []string, out io.Writer) error {
	fset := flag.NewFlagSet("render", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	var f renderFlags
	fset.StringVar(&f.target, "target", "", "cluster to render")
	fset.StringVar(&f.factsFrom, "facts", "live", "live, lock, or the path of a fixture")
	fset.StringVar(&f.accept, "accept", "", "security facts that may change, separated by commas")
	fset.StringVar(&f.only, "only", "", "components to render, separated by commas (default every component)")
	fset.BoolVar(&f.gate, "gate", true, "stop when a security fact differs from the last lock")
	fset.BoolVar(&f.apps, "apps", true, "render the apps of the target (apps/*/app.cue)")
	fset.StringVar(&f.root, "root", ".", "repository root")
	fset.StringVar(&f.build, "build", "build", "build directory")
	fset.StringVar(&f.out, "out", "", "output directory (default <build>/<target>/render)")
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
	if havePrev && f.gate {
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
	b := &cuerender.Backend{Dir: f.root, NoApps: !f.apps}
	if f.only != "" {
		b.Only = strings.Split(f.only, ",")
	}
	return b, nil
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

// cmdPolicy writes internal/bundle/allow.json from config/cue/policy. With --check it writes nothing and fails
// when the file differs. It prints one JSON object: the path and whether the file changed or differs.
func cmdPolicy(args []string, out io.Writer) error {
	fset := flag.NewFlagSet("policy", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	root := fset.String("root", ".", "repository root")
	check := fset.Bool("check", false, "fail when allow.json differs, and write nothing")
	if err := fset.Parse(args); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("policy takes no arguments, got %q", fset.Args())
	}
	want, err := cuerender.Policy(*root, nil)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	path := filepath.Join(*root, "internal", "bundle", "allow.json")
	got, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("policy: %w", err)
	}
	same := string(got) == string(want)
	if *check {
		if !same {
			return fmt.Errorf("policy: %s differs from config/cue/policy; run mise run config:policy", path)
		}
	} else if !same {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	return json.NewEncoder(out).Encode(map[string]any{"path": path, "current": same})
}

// cmdApps writes, or with --check compares, the files that follow from the apps under apps/: the registry of
// config/cue/apps, harness/apps.yaml and internal/bundle/allow.json. It prints {"files": {path: current}}.
func cmdApps(args []string, out io.Writer) error {
	fset := flag.NewFlagSet("apps", flag.ContinueOnError)
	fset.SetOutput(io.Discard)
	root := fset.String("root", ".", "repository root")
	check := fset.Bool("check", false, "fail when a file differs, and write nothing")
	if err := fset.Parse(args); err != nil {
		return fmt.Errorf("apps: %w", err)
	}
	if fset.NArg() != 0 {
		return fmt.Errorf("apps takes no arguments, got %q", fset.Args())
	}
	files, err := cuerender.AppsFiles(*root)
	if err != nil {
		return fmt.Errorf("apps: %w", err)
	}
	current := map[string]bool{}
	var stale []string
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(*root, rel)
		got, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("apps: %w", err)
		}
		current[rel] = string(got) == string(files[rel])
		if current[rel] {
			continue
		}
		stale = append(stale, rel)
		if !*check {
			if err := os.WriteFile(path, files[rel], 0o644); err != nil {
				return fmt.Errorf("apps: %w", err)
			}
		}
	}
	if *check && len(stale) > 0 {
		return fmt.Errorf("apps: %s differ from apps/; run mise run config:apps", strings.Join(stale, ", "))
	}
	return json.NewEncoder(out).Encode(map[string]any{"files": current})
}
