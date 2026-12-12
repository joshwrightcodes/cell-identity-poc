// Package cuerender evaluates config/cue in process, with the CUE Go API.
//
// The config asks for facts in facts.need. Render fills facts.value with what the recorder returns and
// evaluates again, until no new name appears, so the config decides what to read and a read can depend on
// an earlier one (the keytest of each live cell needs the live cells first). The config itself runs
// nothing: the only way out is a fact name that internal/render/facts allows.
package cuerender

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
	cueerrors "cuelang.org/go/cue/errors"
	"cuelang.org/go/cue/load"

	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

// Backend evaluates package config/cue/render of the CUE module in Dir, the repository root. The first Render
// loads and builds that package once;
// each render fills target and the facts into that value, so later renders skip the load. The built value is
// immutable, so renders of other clusters do not see each other's facts.
type Backend struct {
	Dir string
	// Only names the components to render. Empty renders every component of the cluster.
	Only []string
	// Rounds counts the evaluations of the last Render, for the benchmarks.
	Rounds int
	// NoApps renders each cluster without the apps of config/cue/apps, as the parity tests need.
	NoApps bool
	// Overlay adds or replaces files of the module: their content by absolute path, for tests.
	Overlay map[string][]byte

	once    sync.Once
	initErr error
	base    cue.Value
}

func (b *Backend) build() error {
	b.once.Do(func() {
		insts := load.Instances([]string{"./config/cue/render"}, &load.Config{Dir: b.Dir, Overlay: sources(b.Overlay)})
		if err := insts[0].Err; err != nil {
			b.initErr = fmt.Errorf("load config/cue: %w", err)
			return
		}
		b.base = cuecontext.New().BuildInstance(insts[0])
		if err := b.base.Err(); err != nil {
			b.initErr = fmt.Errorf("build config/cue: %s", details(err))
		}
	})
	return b.initErr
}

// Name is "cue".
func (b *Backend) Name() string { return "cue" }

// maxRounds bounds the fact stages, so a config whose needs never settle fails.
const maxRounds = 8

// Render evaluates package render for cluster.
func (b *Backend) Render(ctx context.Context, cluster string, rec *facts.Recorder) (render.Output, error) {
	if err := b.build(); err != nil {
		return render.Output{}, err
	}
	base := b.base.FillPath(cue.ParsePath("target"), cluster).FillPath(cue.ParsePath("only"), strings.Join(b.Only, ",")).
		FillPath(cue.ParsePath("renderApps"), !b.NoApps)
	if err := base.Err(); err != nil {
		return render.Output{}, fmt.Errorf("target %s: %s", cluster, details(err))
	}

	// The facts go in as their JSON, compiled by CUE, so a number stays an integer where it is one and a null stays
	// null. A detour through Go values would turn 5000 into a float and null into top.
	values := map[string]json.RawMessage{}
	v := base
	b.Rounds = 0
	for {
		b.Rounds++
		if b.Rounds > maxRounds {
			return render.Output{}, fmt.Errorf("the fact needs of %s did not settle after %d rounds", cluster, maxRounds)
		}
		obj, err := json.Marshal(values)
		if err != nil {
			return render.Output{}, err
		}
		fv := base.Context().CompileBytes(obj)
		if err := fv.Err(); err != nil {
			return render.Output{}, fmt.Errorf("facts of %s: %s", cluster, details(err))
		}
		v = base.FillPath(cue.ParsePath("facts.value"), fv)
		names, err := needs(v)
		if err != nil {
			return render.Output{}, err
		}
		var fresh []string
		for _, n := range names {
			if _, ok := values[n]; !ok {
				fresh = append(fresh, n)
			}
		}
		if len(fresh) == 0 {
			break
		}
		got, err := rec.GetAll(ctx, fresh)
		if err != nil {
			return render.Output{}, err
		}
		for n, raw := range got {
			if !json.Valid(raw) {
				return render.Output{}, fmt.Errorf("fact %s is not JSON", n)
			}
			values[n] = raw
		}
	}

	var out render.Output
	for _, field := range []string{"checks", "bootstrap", "set", "harness", "link", "bundles", "env", "commonEnv"} {
		fv := v.LookupPath(cue.ParsePath(field))
		if err := fv.Validate(cue.Concrete(true), cue.Final()); err != nil {
			return render.Output{}, fmt.Errorf("%s of %s: %s", field, cluster, details(err))
		}
	}
	// A check in a hidden field or a let that no output references never runs, so every check of the config
	// is under checks, and the whole value is validated with its hidden fields too.
	if err := v.Validate(cue.Concrete(false), cue.Hidden(true)); err != nil {
		return render.Output{}, fmt.Errorf("config of %s: %s", cluster, details(err))
	}
	data, err := json.Marshal(map[string]cue.Value{
		"bootstrap": v.LookupPath(cue.ParsePath("bootstrap")),
		"set":       v.LookupPath(cue.ParsePath("set")),
		"harness":   v.LookupPath(cue.ParsePath("harness")),
		"link":      v.LookupPath(cue.ParsePath("link")),
		"bundles":   v.LookupPath(cue.ParsePath("bundles")),
		"env":       v.LookupPath(cue.ParsePath("env")),
		"commonEnv": v.LookupPath(cue.ParsePath("commonEnv")),
	})
	if err != nil {
		return render.Output{}, fmt.Errorf("export %s: %s", cluster, details(err))
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return render.Output{}, err
	}
	return out, render.Finalise(&out)
}

// needs returns every concrete fact name of facts.need. A label whose list still waits for a fact is
// skipped: it becomes concrete in a later round.
func needs(v cue.Value) ([]string, error) {
	need := v.LookupPath(cue.ParsePath("facts.need"))
	it, err := need.Fields()
	if err != nil {
		return nil, fmt.Errorf("facts.need: %s", details(err))
	}
	set := map[string]bool{}
	for it.Next() {
		var names []string
		if err := it.Value().Decode(&names); err != nil {
			if isIncomplete(it.Value()) {
				continue
			}
			return nil, fmt.Errorf("facts.need.%s: %s", it.Selector(), details(err))
		}
		for _, n := range names {
			set[n] = true
		}
	}
	return slices.Sorted(maps.Keys(set)), nil
}

// isIncomplete reports whether v only waits for more data: the CUE API has no exported test, so it reads
// the messages of the validation errors.
func isIncomplete(v cue.Value) bool {
	err := v.Validate(cue.Concrete(true))
	if err == nil {
		return false
	}
	for _, e := range cueerrors.Errors(err) {
		msg := e.Error()
		if !strings.Contains(msg, "incomplete") && !strings.Contains(msg, "non-concrete") && !strings.Contains(msg, "undefined field") {
			return false
		}
	}
	return true
}

// details prints every error of err with its positions.
func details(err error) string {
	return cueerrors.Details(err, nil)
}

// Policy evaluates package config/cue/policy of the CUE module in root and returns its allow value as
// internal/bundle/allow.json writes it: JSON with two-space indents and a final newline.
func Policy(root string, overlay map[string][]byte) ([]byte, error) {
	insts := load.Instances([]string{"./config/cue/policy"}, &load.Config{Dir: root, Overlay: sources(overlay)})
	if err := insts[0].Err; err != nil {
		return nil, fmt.Errorf("load config/cue/policy: %w", err)
	}
	v := cuecontext.New().BuildInstance(insts[0])
	if err := v.Validate(cue.Concrete(false), cue.Hidden(true)); err != nil {
		return nil, fmt.Errorf("config/cue/policy: %s", details(err))
	}
	allow := v.LookupPath(cue.ParsePath("allow"))
	if err := allow.Validate(cue.Concrete(true), cue.Final()); err != nil {
		return nil, fmt.Errorf("config/cue/policy allow: %s", details(err))
	}
	data, err := json.Marshal(allow)
	if err != nil {
		return nil, fmt.Errorf("export config/cue/policy: %s", details(err))
	}
	var b bytes.Buffer
	if err := json.Indent(&b, data, "", "  "); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// sources turns an overlay of file contents into the form of cue/load.
func sources(overlay map[string][]byte) map[string]load.Source {
	if len(overlay) == 0 {
		return nil
	}
	out := make(map[string]load.Source, len(overlay))
	for path, data := range overlay {
		out[path] = load.FromBytes(data)
	}
	return out
}
