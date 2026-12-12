#!/usr/bin/env bash
# Print the argocd kustomization of this directory, as render.sh builds it, then the AppProjects of roles cell and cp.
# bundlectl projects prints those from the allow-list (internal/bundle/allow.json). Each role goes in a List named
# appprojects-<role>, which argocd.cue unpacks for a cluster of that role. scripts/config-upstream.sh writes the
# output to upstream.yaml, which argocd.cue embeds. The repo server keeps the token @CELL_PROXY_IMAGE@.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
kustomize build --enable-helm --load-restrictor LoadRestrictionsNone "$here"
for role in cell cp; do
  projects="$(cd "$root" && go run ./cmd/bundlectl projects --role "$role" --root "$root")"
  [[ -n "$projects" ]] || { echo "error: argocd upstream: bundlectl printed no project for role $role" >&2; exit 1; }
  echo "---"
  printf '%s\n' "$projects" | ROLE="$role" yq ea '. as $p ireduce ([]; . + [$p])
    | {"apiVersion": "v1", "kind": "List", "metadata": {"name": "appprojects-" + strenv(ROLE)}, "items": .}'
done
