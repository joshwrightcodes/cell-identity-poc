#!/usr/bin/env bash
# Print Kiali from the vendored kiali-server chart of KIALI_VERSION (cells/common.env) with kiali-values.yaml, as
# render.sh templates it. The login signing key differs by cluster, because render.sh derives it from the roots of
# the trust domain of the cluster, so it goes in as the token @KIALI_SIGNING_KEY@, which meshviewhub.cue replaces.
# scripts/config-upstream.sh writes the output to upstream.yaml, which meshviewhub.cue embeds.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
version="$(sed -n 's/^KIALI_VERSION=//p' "$root/cells/common.env")"
[[ -n "$version" ]] || { printf 'error: cells/common.env sets no KIALI_VERSION\n' >&2; exit 1; }
exec helm template kiali "$root/vendor/charts/kiali-server-${version#v}/kiali-server" --namespace mesh-view-system \
  --kube-version 1.37.0 --values "$here/kiali-values.yaml" --set 'login_token.signing_key=@KIALI_SIGNING_KEY@'
