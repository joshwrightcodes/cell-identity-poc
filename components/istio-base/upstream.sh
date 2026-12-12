#!/usr/bin/env bash
# Print the istio-base chart with values.yaml, through the kustomization of this directory. scripts/config-upstream.sh
# writes it to upstream.yaml, which istiobase.cue embeds.
set -euo pipefail
exec kustomize build --enable-helm --load-restrictor LoadRestrictionsNone "$(dirname "$0")"
