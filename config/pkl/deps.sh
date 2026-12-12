#!/usr/bin/env bash
# Fetch the Pkl packages of the spike into config/pkl/deps. pkg.pkl-lang.org, where `pkl project resolve` fetches
# packages, is not reachable from every build host, so the spike pins pkl-k8s by commit and uses it as a local
# dependency. A real adoption would review the package in vendor/README.md and pin it by URI and checksum in
# PklProject.deps.json.
set -euo pipefail
cd "$(dirname "$0")"
PKL_K8S_COMMIT=76b0d352379e942937ef0177a82f79ec5d74b49d # pkl-k8s 1.5.0: Kubernetes up to 1.35
if [[ "$(git -C deps/pkl-k8s rev-parse HEAD 2>/dev/null)" != "$PKL_K8S_COMMIT" ]]; then
  rm -rf deps/pkl-k8s
  git clone -q --filter=blob:none https://github.com/apple/pkl-k8s deps/pkl-k8s
  git -C deps/pkl-k8s checkout -q "$PKL_K8S_COMMIT"
fi
echo "pkl-k8s at $(git -C deps/pkl-k8s rev-parse --short HEAD)"
