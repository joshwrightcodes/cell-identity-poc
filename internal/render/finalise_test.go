package render

import (
	"strings"
	"testing"
)

func TestFinalise(t *testing.T) {
	cm := func(name, v string) map[string]any {
		return map[string]any{"kind": "ConfigMap", "metadata": map[string]any{"name": name, "namespace": "ns"}, "data": map[string]any{"k": v}}
	}
	sts := func(ref string) map[string]any {
		return map[string]any{"kind": "StatefulSet", "metadata": map[string]any{"name": "s", "namespace": "ns"},
			"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{ChecksumAnnotation: ref}}}}}
	}
	out := Output{Bundles: map[string][]map[string]any{"c": {cm("a", `$yaml:{"b":[1],"a":"x"}`), cm("other", "$yaml: is text here? no"), sts("$checksum:ns/a")}}}
	err := Finalise(&out)
	if err == nil || !strings.Contains(err.Error(), "other") {
		t.Fatalf("a bad document must fail and name its ConfigMap, got %v", err)
	}

	out = Output{Bundles: map[string][]map[string]any{"c": {cm("a", `$yaml:{"b":[1],"a":"x"}`), cm("plain", "$checksum:ns/a"), sts("$checksum:ns/a")}}}
	if err := Finalise(&out); err != nil {
		t.Fatal(err)
	}
	objs := out.Bundles["c"]
	if got := objs[0]["data"].(map[string]any)["k"]; got != "a: x\nb:\n- 1\n" {
		t.Errorf("embedded YAML: got %q", got)
	}
	if got := objs[1]["data"].(map[string]any)["k"]; got != "$checksum:ns/a" {
		t.Errorf("a checksum marker in ConfigMap data must pass unchanged, got %q", got)
	}
	sum := podTemplateAnnotations(objs[2])[ChecksumAnnotation].(string)
	if len(sum) != 64 {
		t.Errorf("checksum: got %q", sum)
	}

	out = Output{Bundles: map[string][]map[string]any{"c": {sts("$checksum:ns/missing")}}}
	if err := Finalise(&out); err == nil || !strings.Contains(err.Error(), "ns/missing") {
		t.Fatalf("a checksum of a missing ConfigMap must fail, got %v", err)
	}
}
