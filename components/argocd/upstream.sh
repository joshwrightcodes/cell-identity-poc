#!/usr/bin/env bash
# Print the argocd kustomization of this directory, as render.sh builds it. scripts/config-upstream.sh writes the output
# to upstream.yaml, which argocd.cue embeds. The AppProjects of roles cell and cp come from config/cue/policy, not from
# here. The repo server keeps the token @CELL_PROXY_IMAGE@.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
kustomize build --enable-helm --load-restrictor LoadRestrictionsNone "$here"
