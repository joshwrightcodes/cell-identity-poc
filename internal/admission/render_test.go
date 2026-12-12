package admission

import (
	"bytes"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestEncodeWritesOneDocumentEach(t *testing.T) {
	docs := []map[string]any{
		{"kind": "A", "metadata": map[string]any{"name": "a"}},
		{"kind": "B", "metadata": map[string]any{"name": "b"}},
	}
	var buf bytes.Buffer
	if err := Encode(&buf, docs); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimPrefix(buf.String(), "---\n"), "---\n")
	if len(parts) != 2 {
		t.Fatalf("documents = %d in %q", len(parts), buf.String())
	}
	var got map[string]any
	if err := yaml.Unmarshal([]byte(parts[1]), &got); err != nil || got["kind"] != "B" {
		t.Errorf("second document = %v, %v", got, err)
	}
}

func TestSortDocsByKindThenName(t *testing.T) {
	mk := func(k, n string) map[string]any {
		return map[string]any{"kind": k, "metadata": map[string]any{"name": n}}
	}
	docs := []map[string]any{mk("B", "z"), mk("A", "y"), mk("B", "a")}
	sortDocs(docs)
	var order []string
	for _, d := range docs {
		order = append(order, d["kind"].(string)+d["metadata"].(map[string]any)["name"].(string))
	}
	if strings.Join(order, ",") != "Ay,Ba,Bz" {
		t.Errorf("order = %v", order)
	}
}
