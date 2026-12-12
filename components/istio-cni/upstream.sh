#!/usr/bin/env bash
# Print the istio-cni chart with values.yaml, through the kustomization of this directory. scripts/config-upstream.sh
# writes it to upstream.yaml, which istiocni.cue embeds.
set -euo pipefail
exec kustomize build --enable-helm --load-restrictor LoadRestrictionsNone "$(dirname "$0")"
