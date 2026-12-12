package schema

import (
	"encoding/yaml"
	"strings"
)

// #Upstream reads the YAML stream of components/<name>/upstream.yaml, which scripts/config-upstream.sh writes
// from components/<name>/upstream.sh. A component embeds the file as text:
//
//	_upstream: _ @embed(file="upstream.yaml", type=text)
//	up: schema.#Upstream & {text: _upstream, tokens: "@CELL_NAME@": cluster.name}
//
// tokens replaces each token before the parse, as scripts/hydrate.sh replaces them in the render output. A token
// that is not replaced stays in the text, and render.Finalise refuses it. objects drops empty documents.
#Upstream: {
	text: string
	tokens: [=~"^@[A-Z][A-Z0-9_]*@$"]: string

	// Each step replaces one token in the text of the step before it.
	_keys: [for k, _ in tokens {k}]
	_steps: [text, for i, k in _keys {strings.Replace(_steps[i], k, tokens[k], -1)}]
	objects: [for o in yaml.UnmarshalStream(_steps[len(_steps)-1]) if o != null {o}]
}
