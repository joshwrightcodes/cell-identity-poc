#!/usr/bin/env bash
# Print the Argo CD of the central view: the kustomization of this directory, as render.sh builds it, without the
# CustomResourceDefinitions, which the core Argo CD of the cluster installs. centralview.cue keeps the parts that the
# view runs, and refuses an install that lacks one. argocd-cmd-params-cm keeps the token @APPLICATION_NAMESPACES@.
# scripts/config-upstream.sh writes the output to upstream.yaml, which centralview.cue embeds.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
kustomize build --load-restrictor LoadRestrictionsNone "$here" | yq 'select(.kind != "CustomResourceDefinition")'
