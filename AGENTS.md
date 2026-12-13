# Agent Instructions

## Tools

- Run every tool through `mise run <task>` or `mise x -- <tool>`, because `mise.toml` pins the versions.
- Use the kubeconfig context that kind writes, `kind-<cluster>`. Do not write another kubeconfig file.
- CI pins the same mise version as the local install, in `.github/workflows/unit.yml`. Update both together, because an older mise cannot read the `mise.lock` format of a newer one.
- Run Go only through mise. `mise.toml` sets `GOFLAGS=-mod=readonly`, because `vendor/` holds review records, not Go modules.
- Every Docker command uses the PoC VM through `DOCKER_HOST` in `mise.toml`. Do not change the Docker context.

## Commands

Each gate that leaves state has a `gate:mN:repair` task. The option `gate:mN:repair -- --check` only reports. Build the images first with `mise run images`.

| Task | Command |
| --- | --- |
| Start or stop the Colima VM | `mise run vm:up`, `mise run vm:down` |
| Repair NetworkPolicies after the node addresses move (README "Restart of the VM") | `mise run harness:readdress` |
| Create the clusters, build the images, install the components and create both cells (README "Provisioning") | `mise run harness:up` |
| Report health, verify every cluster or print pod logs (README "Operator status and logs") | `mise run harness:status`, `mise run harness:verify`, `mise run harness:logs all app.kubernetes.io/name=otel-uplink` |
| Build the images into `build/images.env`, or delete all five clusters | `mise run images`, `mise run harness:down` |
| Create, check or delete one cell (`CELL` defaults to `dev-cell-1`) | `CELL=management mise run cell:up`, `mise run cell:verify`, `mise run cell:down` |
| Restart `celld`, the SPIRE server or the sidecars (README "Collectors and uplinks") | `CELL=dev-cp mise run cell:restart`, `CELL=dev-cell-1 mise run cell:restart-mesh` |
| Run the link phase of `management` (README "Central Argo CD view") | `mise run cell:link` |
| Open a UI: Argo CD view, Kiali, Grafana or Argo CD | `mise run view:ui`, `mise run mesh:ui`, `mise run obs:ui`, `mise run obs:password`, `mise run cell:ui` |
| Show the tunnels, rotate the view keys or the Grafana password, or remove what `cell:ui` wrote | `mise run mesh:status`, `mise run view:rotate-keys`, `mise run obs:rotate-password`, `mise run cell:ui:clean` |
| Write the dashboards from `internal/dashboards`, or list files that differ (README "Dashboards and alert rules") | `mise run obs:dashboards`, `mise run obs:dashboards:check` |
| Report each hop of the telemetry path of one cluster | `mise run obs:uplink-status dev-cell-1` |
| Render bundles, then push them after a change to a cell or `dev-cp`, which take only signed sets | `mise run cell:hydrate`, `CELL=<cluster> mise run cell:hydrate && mise run bundle -- publish --target <cluster> --wait` |
| Push to `management`, or break glass in a cluster with a signed state | `CELL=management mise run cell:publish`, `CELL=<cluster> BUNDLE_PUBLISH_UNSIGNED=1 mise run cell:publish` |
| Publish, get, verify, cosign or repair signed bundle sets (README "Signed bundle sets") | `mise run bundle -- publish --target dev-cp --wait` |
| Render a cluster with the config language spike (see `docs/design/config-language.md`) | `mise x -- go run ./cmd/bundlectl render --target dev-cp --facts config/testdata/reference/facts.json` |
| Write `internal/bundle/allow.json` from `config/pkl/policy` and `apps/*/app.pkl` (`:check` only compares; see `apps/README.md`) | `mise run config:policy`, `mise run config:policy:check` |
| Fetch upstream files for review, or move `dev-cp` to the scoped External Secrets Operator | `mise run vendor:fetch`, `mise run eso:migrate` |
| Connect the External Secrets Operator to the secret manager (README "Keys") | `mise run secrets:connect` |
| Replace the intermediate CA of each SPIRE server of `dev-cp` or of one server, or the CA of `management` (README "Keys"). Only the owner replaces an intermediate, because the task reads the root CA key | `CELL=dev-cp mise run pki:rotate-intermediate -- --all`, `CELL=dev-cp mise run pki:rotate-intermediate -- --server 1`, `mise run mgmt:rotate-ca` |
| Rotate the password of the SPIRE datastore of `dev-cp`, or only report its state (README "SPIRE high availability") | `mise run spire:rotate-datastore-password`, `mise run spire:rotate-datastore-password -- --check` |
| Run the Go tests, or check the Go code | `mise run test -- ./internal/topology/...`, `mise run lint` |
| Run one gate (README "Gate of M<n>"). M8 to M13 and M15 need `POC_APPROVER`. `GATE_M8_LONG=1`, the `GATE_M11_*` flags and `GATE_M12_ROTATE=1` add long tests | `mise run gate:m1`, `mise run gate:m11` |
| Run the M13 gate of SPIRE high availability and the attestation limits, or check what it left (README "Gate of M13") | `mise run gate:m13`, `mise run gate:m13:repair -- --check` |
| Run the gates as tiers: `fast` (M1 to M8, M10, M12, M15, M13), `slow` (M9, then M11) or `all` | `mise run poc:gate -- fast` |
| Run the manual drills of M4 and M5 and the provision run of M6, each alone after its gate | `mise run gate:m4:rotate`, `mise run gate:m5:soak`, `mise run gate:m5:drill`, `mise run gate:m6:provision` |
| Run the key service `kmsd`, make and rotate the KEKs, encrypt a cluster, or restart a node (README "Encryption at rest") | `mise run kms:serve -- start`, `mise run kms:create-kek -- --all`, `mise run kms:rotate-kek -- --cluster dev-cell-2`, `mise run kms:rotate-tls -- --all`, `mise run kms:encrypt -- status --cluster dev-cp`, `mise run kms:node-restart -- --cluster dev-cell-2` |
| Apply the admission policies again after a change of `internal/admission/rules.json`, in warn mode when a policy refuses a system object (README "Least privilege") | `HARNESS_ONLY=admission CELL=dev-cell-1 mise run cell:up`, `ADMISSION_WARN_ONLY=1 HARNESS_ONLY=admission CELL=dev-cell-1 mise run cell:up` |
| Run the host service on this Mac (README "Host service and mgmtd") | `mise run hostsvc:serve -- status` |
| Ask for a cell, wait, withdraw, recreate, retry or cancel (README "Provisioning") | `mise run portal -- request --cell dev-cell-1 --wait` |
| Run `mgmtd ctl`: `status`, `records`, `keys`, `restore`, `backup`, `backups`, `rotate-signing-key` or `reset-state` (README "Rotate the signing key of mgmtd") | `mise run mgmt -- status` |
| Run `cellgw ctl`: `status`, `queue`, `outbox`, `enqueue`, `inject`, `backup`, `backups` (README "Cell gateway"), or start with an empty store | `mise run gw -- status`, `mise run gw:reset` |
| Trace or close a signed operation | `mise run ops -- trace <id>` |
| Create, check and rotate approver keys, and keep the directory (README "Approvals in the cell") | `mise run approver:create-key -- --id approver-a --role platform`, `mise run approvers -- show`, `mise run approve -- show --target dev-cell-1`, `mise run approverctl -- pub` |
| Manage recovery keys, key sets and the epoch (README "Key sets and recovery") | `mise run recovery:check-key`, `mise run keysets -- show`, `mise run epoch -- show`, `mise run keysetctl -- pub` |
| Rotate the root of `dev-cp` (owner only; README "Rotate the root of dev-cp") | `mise run pki:rotate-root` |
| Back up and restore the stores (README "Back up and restore") | `mise run mgmt:restore-state -- --from <name>`, `mise run mgmt:resume`, `mise run gw:restore -- --from <name>` |
| Cut and heal links, switch the SVID lifetime, revoke a cell (README "Island mode and revocation") | `mise run partition -- cut --from dev-cell-2 --to dev-cp --hold 10`, `mise run svid-ttl -- show`, `mise run mgmt -- revoke --cell dev-cell-2`, `mise run revoke -- local --cell dev-cell-2` |
| Create, check and rotate the operator key (README "Operator key") | `mise run operator:create-key`, `mise run operator:restore-key`, `mise run operator:check-key`, `mise run operator:rotate-key` |

## References

| Need | File |
| --- | --- |
| Base cell design and rules | `docs/design/base-cell.md` |
| Onboard an app in Pkl: the spec, its kinds and its placement | `apps/README.md` |
| Config language spike: CUE and Pkl backends, facts and lock | `docs/design/config-language.md` |
| Layout and workflow | `README.md` |
| Upstream files and their review | `vendor/README.md` |

## Key Conventions

- Add a component as `components/<name>/`, then add it to a component set in `scripts/lib.sh`.
  An Argo CD component goes in a set that `COMPONENTS` takes. A harness component, which stays outside
  Argo CD, goes in a set that `HARNESS_COMPONENTS` takes. `cell:up` applies harness components itself.
  A link component reads live facts of other clusters, goes in a set that `LINK_COMPONENTS` takes, and
  renders and applies in the link phase (`scripts/link.sh`). `CELL_UP_SKIP_LINK=1` skips that phase.
- Every harness and link object carries the label `cell.poc.internal/harness=<component>`.
- A component is a kustomization, or an executable `render.sh` that prints YAML.
- `@CELL_NAME@` and `@CELL_MESH_TRUST_DOMAIN@` in rendered output are replaced by `scripts/hydrate.sh`.
- Extra Application fields for a component go in `components/<name>/application.yaml`.
- Each new rule in the design gets a check in `scripts/verify.sh`.
- Pin every image by digest.
- Add each new account, node port, host field or writer of harness ConfigMaps to `internal/admission/rules.json` in the same change. A new platform cluster object belongs in `config/pkl/policy/base.json`. Then run `mise run config:policy`; do not edit `internal/bundle/allow.json` by hand.
- Review third-party files before they run, and record the result in `vendor/README.md`.
- `build/` is generated. Do not edit it or commit it.

Cell settings come from `cells/common.env` and `cells/<cluster>.env` alone. `scripts/lib.sh` drops every variable that a cell env file defines before it sources them, so an override in the shell, for example `SPIRE_SVID_TTL=1m CELL=dev-cp mise run cell:up`, has no effect. Edit the file instead.
