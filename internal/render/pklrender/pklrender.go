// Package pklrender evaluates config/pkl through pkl-go.
//
// pkl-go runs the pkl binary as a child process and serves its reads. The config reads facts with
// read("fact:<name>"); this package serves that scheme from the recorder, so the allow-list of
// internal/render/facts applies as it does for CUE. Pkl reads lazily and one at a time: a fact is read only when
// an output needs it, but reads do not run in parallel.
//
// The evaluator may read modules only from pkl:, file: (the project) and projectpackage: (pkl-k8s), and
// resources only from prop: (the target), file: (the embedded config files) and fact:. It sets no environment
// variable and allows no http, so env: and https: reads fail.
package pklrender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/apple/pkl-go/pkl"

	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

// Find returns the path of the pkl binary.
func Find() (string, error) { return exec.LookPath("pkl") }

// Backend evaluates the Pkl project in Dir (config/pkl).
type Backend struct {
	Dir string
	Pkl string
	// Reads counts the fact reads of the last Render, for the benchmarks.
	Reads int
}

// Name is "pkl".
func (b *Backend) Name() string { return "pkl" }

// Render evaluates render/Render.pkl for cluster.
func (b *Backend) Render(ctx context.Context, cluster string, rec *facts.Recorder) (render.Output, error) {
	dir, err := filepath.Abs(b.Dir)
	if err != nil {
		return render.Output{}, err
	}
	reader := &factReader{ctx: ctx, rec: rec}
	ev, err := pkl.NewProjectEvaluatorWithCommand(ctx, &url.URL{Scheme: "file", Path: dir}, []string{b.Pkl}, func(o *pkl.EvaluatorOptions) {
		o.Properties = map[string]string{"target": cluster}
		o.RootDir = dir
		o.AllowedModules = []string{"pkl:", "file:", "projectpackage:"}
		o.AllowedResources = []string{"prop:", "file:", "fact:"}
		o.ResourceReaders = append(o.ResourceReaders, reader)
		o.Env = map[string]string{}
		o.Logger = pkl.NoopLogger
	})
	if err != nil {
		return render.Output{}, fmt.Errorf("start pkl: %w", err)
	}
	defer ev.Close()

	text, err := ev.EvaluateOutputText(ctx, pkl.FileSource(dir, "render", "Render.pkl"))
	b.Reads = reader.reads
	if reader.err != nil {
		return render.Output{}, reader.err
	}
	if err != nil {
		return render.Output{}, fmt.Errorf("config/pkl of %s: %w", cluster, err)
	}
	var out render.Output
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return render.Output{}, fmt.Errorf("output of %s: %w", cluster, err)
	}
	return out, render.Finalise(&out)
}

// factReader serves fact:<name> from the recorder. The first refusal is kept, because Pkl turns a read error
// into an evaluation error that names the read but loses the cause.
type factReader struct {
	ctx   context.Context
	rec   *facts.Recorder
	reads int
	err   error
}

func (r *factReader) Scheme() string                                  { return "fact" }
func (r *factReader) IsGlobbable() bool                               { return false }
func (r *factReader) HasHierarchicalUris() bool                       { return false }
func (r *factReader) ListElements(url.URL) ([]pkl.PathElement, error) { return nil, nil }

func (r *factReader) Read(u url.URL) ([]byte, error) {
	name := u.Opaque
	if name == "" {
		name = strings.TrimPrefix(u.Path, "/")
	}
	if name == "" {
		return nil, errors.New("fact: without a name")
	}
	r.reads++
	raw, err := r.rec.Get(r.ctx, name)
	if err != nil && r.err == nil {
		r.err = err
	}
	return raw, err
}
