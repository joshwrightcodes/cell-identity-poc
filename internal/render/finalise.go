package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// The writer, not the language, prints the text that depends on serialisation, so both backends give the same
// bytes. A config marks two kinds of value with a prefix, and Finalise replaces them:
//
//   - A value of ConfigMap data that starts with YAMLPrefix holds a JSON document. Finalise prints it as YAML
//     with sorted keys, as YAML prints the objects themselves.
//   - An annotation that starts with ChecksumPrefix, on an object or on its pod template (also the one of a
//     CronJob), names objects of the same bundle separated by commas: namespace/name for a ConfigMap, or
//     Kind/namespace/name for any other kind. Finalise replaces it with the SHA-256 of the YAML stream of those
//     objects, after the YAML markers are replaced.
//
// Only these places are read, so a value elsewhere that starts with a prefix passes unchanged. Finalise then
// refuses a bundle that still holds a hydrate token (@NAME@), as scripts/hydrate.sh does.
const (
	YAMLPrefix         = "$yaml:"
	ChecksumPrefix     = "$checksum:"
	ChecksumAnnotation = "cell.poc.internal/config-checksum"
)

// Finalise replaces the markers in every bundle of out.
func Finalise(out *Output) error {
	for name, objs := range out.Bundles {
		if err := finaliseBundle(objs); err != nil {
			return fmt.Errorf("bundle %s: %w", name, err)
		}
		for _, o := range objs {
			if tok := findToken(o); tok != "" {
				return fmt.Errorf("bundle %s: %s holds the token %s, which nothing replaces", name, Key(o), tok)
			}
		}
	}
	return nil
}

func finaliseBundle(objs []map[string]any) error {
	configMaps := map[string]map[string]any{}
	for _, o := range objs {
		if o["kind"] != "ConfigMap" {
			continue
		}
		md, _ := o["metadata"].(map[string]any)
		configMaps[fmt.Sprintf("%v/%v", md["namespace"], md["name"])] = o
		data, _ := o["data"].(map[string]any)
		for k, v := range data {
			s, ok := v.(string)
			if !ok || !strings.HasPrefix(s, YAMLPrefix) {
				continue
			}
			var doc any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(s, YAMLPrefix)), &doc); err != nil {
				return fmt.Errorf("%s data %s: %w", Key(o), k, err)
			}
			b, err := yaml.Marshal(doc)
			if err != nil {
				return fmt.Errorf("%s data %s: %w", Key(o), k, err)
			}
			data[k] = string(b)
		}
	}
	byKey := map[string]map[string]any{}
	for _, o := range objs {
		byKey[Key(o)] = o
	}
	for _, o := range objs {
		for _, ann := range annotationMaps(o) {
			for k, v := range ann {
				s, ok := v.(string)
				if !ok || !strings.HasPrefix(s, ChecksumPrefix) {
					continue
				}
				var list []map[string]any
				for ref := range strings.SplitSeq(strings.TrimPrefix(s, ChecksumPrefix), ",") {
					var obj map[string]any
					if strings.Count(ref, "/") == 1 {
						obj = configMaps[ref]
					} else {
						obj = byKey[ref]
					}
					if obj == nil {
						return fmt.Errorf("%s: the checksum %s names %s, which the bundle does not hold", Key(o), k, ref)
					}
					list = append(list, obj)
				}
				stream, err := YAML(list)
				if err != nil {
					return err
				}
				sum := sha256.Sum256(stream)
				ann[k] = hex.EncodeToString(sum[:])
			}
		}
	}
	return nil
}

var tokenRE = regexp.MustCompile(`@[A-Z][A-Z0-9_]*@`)

// findToken returns the first hydrate token in a string of v, or "".
func findToken(v any) string {
	switch x := v.(type) {
	case string:
		return tokenRE.FindString(x)
	case map[string]any:
		for _, e := range x {
			if t := findToken(e); t != "" {
				return t
			}
		}
	case []any:
		for _, e := range x {
			if t := findToken(e); t != "" {
				return t
			}
		}
	}
	return ""
}

// annotationMaps returns the annotations of o, of its pod template and of the pod template of a CronJob.
func annotationMaps(o map[string]any) []map[string]any {
	var out []map[string]any
	add := func(m map[string]any) {
		md, _ := m["metadata"].(map[string]any)
		if ann, ok := md["annotations"].(map[string]any); ok {
			out = append(out, ann)
		}
	}
	add(o)
	spec, _ := o["spec"].(map[string]any)
	if tmpl, ok := spec["template"].(map[string]any); ok {
		add(tmpl)
	}
	job, _ := spec["jobTemplate"].(map[string]any)
	js, _ := job["spec"].(map[string]any)
	if tmpl, ok := js["template"].(map[string]any); ok {
		add(tmpl)
	}
	return out
}

func podTemplateAnnotations(o map[string]any) map[string]any {
	spec, _ := o["spec"].(map[string]any)
	tmpl, _ := spec["template"].(map[string]any)
	md, _ := tmpl["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	return ann
}
