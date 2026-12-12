// Package render evaluates the cluster config (config/cue) for one cluster and writes its
// bundles. A backend returns plain data; this package writes the YAML, so both backends give the same
// bytes for the same objects, and the bytes do not depend on the language.
package render

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

// Output is what a backend evaluates for one cluster.
type Output struct {
	// Bootstrap is layer 1: the kind cluster, the components that cell:up applies itself, and the root Application.
	Bootstrap Bootstrap `json:"bootstrap"`
	// Set holds the Argo CD components of layers 2 and 3. Digest is empty until a publish fills it.
	Set []bundle.Component `json:"set"`
	// Harness and Link hold the components that the harness applies itself.
	Harness []map[string]any `json:"harness"`
	Link    []map[string]any `json:"link"`
	// Bundles holds the objects of each ported component.
	Bundles map[string][]map[string]any `json:"bundles"`
	// Env and CommonEnv hold the settings of cells/<cluster>.env and cells/common.env, as the files write them.
	Env       map[string]string `json:"env"`
	CommonEnv map[string]string `json:"commonEnv"`
}

// Bootstrap is layer 1 of a cluster.
type Bootstrap struct {
	Kind  map[string]any `json:"kind"`
	Apply []string       `json:"apply"`
	Root  map[string]any `json:"root"`
}

// Backend evaluates the config of one cluster, reading facts through rec.
type Backend interface {
	Name() string
	Render(ctx context.Context, cluster string, rec *facts.Recorder) (Output, error)
}

// YAML writes objects as a YAML stream. Each document starts with "---" and has sorted keys.
func YAML(objects []map[string]any) ([]byte, error) {
	var b bytes.Buffer
	for _, o := range objects {
		data, err := yaml.Marshal(o)
		if err != nil {
			return nil, err
		}
		b.WriteString("---\n")
		b.Write(data)
	}
	return b.Bytes(), nil
}

// Docs parses a YAML stream into objects, skipping empty documents. The split takes the line break before each
// separator, so each document gets it back: a block scalar that ends a document keeps its final line break, as
// kubectl reads it.
func Docs(stream []byte) ([]map[string]any, error) {
	var out []map[string]any
	for doc := range strings.SplitSeq("\n"+string(stream), "\n---\n") {
		if strings.TrimSpace(doc) == "" {
			continue
		}
		var o map[string]any
		if err := yaml.Unmarshal([]byte(doc+"\n"), &o); err != nil {
			return nil, err
		}
		if o != nil {
			out = append(out, o)
		}
	}
	return out, nil
}

// Key is kind/namespace/name.
func Key(o map[string]any) string {
	md, _ := o["metadata"].(map[string]any)
	return fmt.Sprintf("%v/%v/%v", o["kind"], md["namespace"], md["name"])
}

// Diff compares two lists of objects as Argo CD applies them: by key, with each object normalised by
// norm. It returns one line for each difference, and nil when the lists hold the same objects.
func Diff(want, got []map[string]any, norm func(map[string]any) map[string]any) []string {
	index := func(list []map[string]any) (map[string]any, []string) {
		m := map[string]any{}
		var order []string
		for _, o := range list {
			k := Key(o)
			order = append(order, k)
			m[k] = roundTrip(norm(o))
		}
		return m, order
	}
	w, worder := index(want)
	g, gorder := index(got)
	var out []string
	for _, k := range slices.Sorted(maps.Keys(w)) {
		gv, ok := g[k]
		if !ok {
			out = append(out, "missing "+k)
			continue
		}
		if !reflect.DeepEqual(w[k], gv) {
			out = append(out, fmt.Sprintf("differs %s:\n%s", k, valueDiff("", w[k], gv)))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(g)) {
		if _, ok := w[k]; !ok {
			out = append(out, "extra "+k)
		}
	}
	if len(out) == 0 && !slices.Equal(worder, gorder) {
		out = append(out, fmt.Sprintf("order differs:\n  want %v\n  got  %v", worder, gorder))
	}
	return out
}

// roundTrip gives JSON numbers and maps one form on both sides.
func roundTrip(v any) any {
	data, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(data, &out)
	return out
}

func valueDiff(path string, want, got any) string {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			break
		}
		var b strings.Builder
		keys := slices.Sorted(maps.Keys(w))
		for k := range g {
			if _, ok := w[k]; !ok {
				keys = append(keys, k)
			}
		}
		for _, k := range keys {
			if !reflect.DeepEqual(w[k], g[k]) {
				b.WriteString(valueDiff(path+"."+k, w[k], g[k]))
			}
		}
		return b.String()
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			break
		}
		var b strings.Builder
		for i := range w {
			if !reflect.DeepEqual(w[i], g[i]) {
				b.WriteString(valueDiff(fmt.Sprintf("%s[%d]", path, i), w[i], g[i]))
			}
		}
		return b.String()
	}
	wj, _ := json.Marshal(want)
	gj, _ := json.Marshal(got)
	return fmt.Sprintf("  %s\n    want %s\n    got  %s\n", path, wj, gj)
}
