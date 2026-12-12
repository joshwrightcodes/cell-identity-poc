#!/usr/bin/env bash
# Print the External Secrets Operator chart of EXTERNAL_SECRETS_VERSION (cells/common.env) with values.yaml, as
# render.sh templates it. The controller namespace differs by cluster, so it goes in as the token
# @SCOPED_NAMESPACE@, which externalsecrets.cue replaces. scripts/config-upstream.sh writes the output to
# upstream.yaml, which externalsecrets.cue embeds.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
version="$(sed -n 's/^EXTERNAL_SECRETS_VERSION=//p' "$root/cells/common.env")"
[[ -n "$version" ]] || { printf 'error: cells/common.env sets no EXTERNAL_SECRETS_VERSION\n' >&2; exit 1; }
exec helm template external-secrets "$root/vendor/charts/external-secrets-$version/external-secrets" \
  --namespace external-secrets --kube-version 1.37.0 --values "$here/values.yaml" \
  --set-string 'scopedNamespace=@SCOPED_NAMESPACE@'
