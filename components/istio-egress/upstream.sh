#!/usr/bin/env bash
# Print the gateway chart with values.yaml, and allowed-hosts.yaml, through the kustomization of this directory.
# scripts/config-upstream.sh writes it to upstream.yaml, which istioegress.cue embeds. Nothing in it depends on the
# cluster.
set -euo pipefail
exec kustomize build --enable-helm --load-restrictor LoadRestrictionsNone "$(dirname "$0")"
