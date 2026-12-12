package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"sigs.k8s.io/yaml"
)

// The writer, not the language, prints the text that depends on serialisation, so both backends give the same
// bytes. A config marks two kinds of value with a prefix, and Finalise replaces them:
//
//   - A value of ConfigMap data that starts with YAMLPrefix holds a JSON document. Finalise prints it as YAML
//     with sorted keys, as YAML prints the objects themselves.
//   - The annotation ChecksumAnnotation of a pod template that starts with ChecksumPrefix names ConfigMaps of the
//     same bundle, as namespace/name separated by commas. Finalise replaces it with the SHA-256 of the YAML
//     stream of those ConfigMaps, after their own markers are replaced.
//
// Only these two places are read, so a value elsewhere that starts with a prefix passes unchanged.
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
	for _, o := range objs {
		ann := podTemplateAnnotations(o)
		s, ok := ann[ChecksumAnnotation].(string)
		if !ok || !strings.HasPrefix(s, ChecksumPrefix) {
			continue
		}
		var list []map[string]any
		for ref := range strings.SplitSeq(strings.TrimPrefix(s, ChecksumPrefix), ",") {
			cm, ok := configMaps[ref]
			if !ok {
				return fmt.Errorf("%s: the checksum names ConfigMap %s, which the bundle does not hold", Key(o), ref)
			}
			list = append(list, cm)
		}
		stream, err := YAML(list)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(stream)
		ann[ChecksumAnnotation] = hex.EncodeToString(sum[:])
	}
	return nil
}

func podTemplateAnnotations(o map[string]any) map[string]any {
	spec, _ := o["spec"].(map[string]any)
	tmpl, _ := spec["template"].(map[string]any)
	md, _ := tmpl["metadata"].(map[string]any)
	ann, _ := md["annotations"].(map[string]any)
	return ann
}
