package admission

import (
	"bytes"
	"fmt"
	"io"
	"sort"

	"sigs.k8s.io/yaml"
)

// Inputs are the facts of one cluster that the render needs beyond the rules file.
type Inputs struct {
	Role     string
	Cluster  string
	Subjects []Subject
	WarnOnly bool
}

// HarnessExpr is the CEL expression that matches a request of the harness. It needs the user and the group.
func HarnessExpr(r Rules) string {
	return fmt.Sprintf("request.userInfo.username == '%s' && '%s' in request.userInfo.groups", r.Harness.User, r.Harness.Group)
}

// Render returns the admission objects of one cluster, sorted by kind and name. A role that the
// rules file does not hold gets none.
func Render(r Rules, in Inputs) ([]map[string]any, error) {
	if _, ok := r.Roles[in.Role]; !ok {
		return []map[string]any{}, nil
	}
	var docs []map[string]any
	docs = append(docs, identityPods(r, in)...)
	docs = append(docs, identityTokens(r, in)...)
	docs = append(docs, identityConnect(r, in)...)
	docs = append(docs, exposureLimits(r, in)...)
	docs = append(docs, namespaceDefaultDeny(r, in)...)
	docs = append(docs, harnessWriters(r, in)...)
	clusterObjects, err := platformClusterObjects(r, in)
	if err != nil {
		return nil, err
	}
	docs = append(docs, clusterObjects...)
	sortDocs(docs)
	return append([]map[string]any{}, docs...), nil
}

func sortDocs(docs []map[string]any) {
	name := func(d map[string]any) (string, string) {
		kind, _ := d["kind"].(string)
		meta, _ := d["metadata"].(map[string]any)
		n, _ := meta["name"].(string)
		return kind, n
	}
	sort.SliceStable(docs, func(i, j int) bool {
		ki, ni := name(docs[i])
		kj, nj := name(docs[j])
		if ki != kj {
			return ki < kj
		}
		return ni < nj
	})
}

// Encode writes the objects as YAML documents, each after a line with three hyphens.
func Encode(w io.Writer, docs []map[string]any) error {
	for _, d := range docs {
		raw, err := yaml.Marshal(d)
		if err != nil {
			return err
		}
		if _, err := w.Write(append([]byte("---\n"), bytes.TrimLeft(raw, "\n")...)); err != nil {
			return err
		}
	}
	return nil
}

// unchanged is the CEL term that a top-level field of the object has the same presence and value as in oldObject.
func unchanged(field string) string {
	return "(has(object." + field + ") == has(oldObject." + field + ") && (!has(object." + field + ") || object." + field + " == oldObject." + field + "))"
}
