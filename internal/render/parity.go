package render

import (
	"encoding/json"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

var hexSum = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParityNormalise removes the differences that the port to config/cue makes on purpose, for a Diff against the
// render.sh output:
//   - A config checksum (an annotation whose key holds "checksum"): render.sh hashed the yq text of its ConfigMaps,
//     and the port hashes the final objects (Finalise). Both are a SHA-256 of the config.
//   - Documents in ConfigMap and Secret data: yq, jq and CUE print YAML and JSON with other spacing and key order.
//     The parity tests compare the parsed documents.
func ParityNormalise(o map[string]any) map[string]any {
	data, _ := json.Marshal(o)
	var c map[string]any
	_ = json.Unmarshal(data, &c)
	normaliseAnnotations(c)
	if spec, ok := c["spec"].(map[string]any); ok {
		if tmpl, ok := spec["template"].(map[string]any); ok {
			normaliseAnnotations(tmpl)
		}
		if job, ok := spec["jobTemplate"].(map[string]any); ok {
			if js, ok := job["spec"].(map[string]any); ok {
				if tmpl, ok := js["template"].(map[string]any); ok {
					normaliseAnnotations(tmpl)
				}
			}
		}
	}
	if c["kind"] == "ConfigMap" || c["kind"] == "Secret" {
		for _, field := range []string{"data", "stringData"} {
			d, ok := c[field].(map[string]any)
			if !ok {
				continue
			}
			for k, v := range d {
				s, ok := v.(string)
				if !ok {
					continue
				}
				var doc any
				if err := yaml.Unmarshal([]byte(s), &doc); err == nil {
					switch doc.(type) {
					case map[string]any, []any:
						d[k] = doc
					}
				}
			}
		}
	}
	return c
}

func normaliseAnnotations(o map[string]any) {
	md, _ := o["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	for k, v := range ann {
		if s, _ := v.(string); strings.Contains(k, "checksum") && hexSum.MatchString(s) {
			ann[k] = "<checksum>"
		}
	}
}
