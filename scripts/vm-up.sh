#!/usr/bin/env bash
# Start the Colima VM that runs the kind clusters. When this run started the VM, check the node addresses of the clusters and print the repair command
# when one moved.
set -euo pipefail
cd "$(dirname "$0")/.."

started=1
if colima status --profile poc >/dev/null 2>&1; then started=0; fi
colima start --profile poc --vm-type vz --cpu 14 --memory 40 --disk 120 --runtime docker
# Five kind nodes need more inotify instances than the default of 128. The setting resets on VM restart.
colima ssh --profile poc -- sudo sysctl -w fs.inotify.max_user_instances=1024 fs.inotify.max_user_watches=1048576
if ((started)); then scripts/readdress.sh --check --advise || true; fi
