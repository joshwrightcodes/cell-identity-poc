// Package pklrender evaluates config/pkl through pkl-go.
//
// pkl-go runs the pkl binary as a child process and serves its reads. The config reads facts with
// read("fact:<name>"); this package serves that scheme from the recorder, so the allow-list of
// internal/render/facts applies as it does for CUE. Pkl reads lazily and one at a time: a fact is read only when
// an output needs it, but reads do not run in parallel.
//
// The evaluator may read modules only from pkl:, projectpackage: (pkl-k8s) and the files below config/pkl and
// apps, and resources only from prop: (the target), fact: and the same files. It sets no environment variable and
// allows no http, so env: and https: reads fail.
package pklrender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/apple/pkl-go/pkl"

	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

// Find returns the path of the pkl binary.
func Find() (string, error) { return exec.LookPath("pkl") }

// Backend evaluates the Pkl project config/pkl of the repository root Dir, and the apps below it. The first Render starts one pkl process and loads the
// project; later renders reuse both and start only a new evaluator, with its own fact reader. Close stops the
// process.
type Backend struct {
	Dir string
	Pkl string
	// Reads counts the fact reads of the last Render, for the benchmarks.
	Reads int

	once    sync.Once
	initErr error
	dir     string
	manager pkl.EvaluatorManager
	project *pkl.Project
}

// Name is "pkl".
func (b *Backend) Name() string { return "pkl" }

// Close stops the pkl process.
func (b *Backend) Close() error {
	if b.manager == nil {
		return nil
	}
	return b.manager.Close()
}

// options are the settings of every evaluator: no environment, no http, and only the module and resource
// schemes that the config needs.
func (b *Backend) options(o *pkl.EvaluatorOptions) {
	o.RootDir = b.dir
	files := []string{b.filesBelow("config", "pkl"), b.filesBelow("apps")}
	o.AllowedModules = append([]string{"^pkl:", "^projectpackage:"}, files...)
	o.AllowedResources = append([]string{"^prop:", "^fact:"}, files...)
	o.Env = map[string]string{}
	o.Logger = pkl.NoopLogger
}

// filesBelow is the pattern of the file: URLs below a directory of the repository.
func (b *Backend) filesBelow(dir ...string) string {
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(append([]string{b.dir}, dir...)...)) + "/"}
	return "^file:(//)?" + regexp.QuoteMeta(strings.TrimPrefix(u.String(), "file://"))
}

// start runs pkl and loads PklProject. pkl-go's EvaluatorManager.NewProjectEvaluator starts a second process
// from the pkl on PATH, not from the manager, so the project is loaded here.
func (b *Backend) start(ctx context.Context) error {
	b.once.Do(func() {
		if b.dir, b.initErr = filepath.Abs(b.Dir); b.initErr != nil {
			return
		}
		// Pkl compares the real path of each file with the root.
		if b.dir, b.initErr = filepath.EvalSymlinks(b.dir); b.initErr != nil {
			return
		}
		b.manager = pkl.NewEvaluatorManagerWithCommand([]string{b.Pkl})
		ev, err := b.manager.NewEvaluator(ctx, b.options)
		if err != nil {
			b.initErr = fmt.Errorf("start pkl: %w", err)
			return
		}
		defer ev.Close()
		b.project, err = pkl.LoadProjectFromEvaluator(ctx, ev, pkl.FileSource(b.dir, "config", "pkl", "PklProject"))
		if err != nil {
			b.initErr = fmt.Errorf("load config/pkl/PklProject: %w", err)
		}
	})
	return b.initErr
}

// Render evaluates render/Render.pkl for cluster.
func (b *Backend) Render(ctx context.Context, cluster string, rec *facts.Recorder) (render.Output, error) {
	if err := b.start(ctx); err != nil {
		return render.Output{}, err
	}
	reader := &factReader{ctx: ctx, rec: rec}
	ev, err := b.manager.NewEvaluator(ctx, pkl.WithProject(b.project), b.options, func(o *pkl.EvaluatorOptions) {
		o.Properties = map[string]string{"target": cluster}
		o.ResourceReaders = append(o.ResourceReaders, reader)
	})
	if err != nil {
		return render.Output{}, fmt.Errorf("pkl evaluator: %w", err)
	}
	defer ev.Close()

	text, err := ev.EvaluateOutputText(ctx, pkl.FileSource(b.dir, "config", "pkl", "render", "Render.pkl"))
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

// AllowPath is the file that Policy gives, below the repository root.
const AllowPath = "internal/bundle/allow.json"

// Policy evaluates policy/Policy.pkl: the content of AllowPath with the apps of apps/.
func (b *Backend) Policy(ctx context.Context) ([]byte, error) {
	if err := b.start(ctx); err != nil {
		return nil, err
	}
	ev, err := b.manager.NewEvaluator(ctx, pkl.WithProject(b.project), b.options)
	if err != nil {
		return nil, fmt.Errorf("pkl evaluator: %w", err)
	}
	defer ev.Close()
	text, err := ev.EvaluateOutputText(ctx, pkl.FileSource(b.dir, "config", "pkl", "policy", "Policy.pkl"))
	if err != nil {
		return nil, fmt.Errorf("config/pkl/policy: %w", err)
	}
	return []byte(strings.TrimRight(text, "\n") + "\n"), nil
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
