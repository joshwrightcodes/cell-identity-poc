# Get started with the cell identity PoC

This guide takes a clean Mac to the four web UIs of the PoC.
The [README](../README.md) holds the details, and most sections below link to it.

## What the PoC shows

Five kind clusters run in one Colima VM: `management`, `dev-cp`, two cells and a `rogue` cluster.
Each workload proves who it is with a SPIFFE ID from SPIRE, and no cluster holds a copied credential.
The UIs in `management` show the cells, their telemetry and their meshes, and they cannot change a cell.

## What you need

- A Mac with Apple silicon and macOS 26 or later.
- Room for the VM. `mise run vm:up` asks for 14 CPUs, 40 GB of memory and 120 GB of disk.
- git and [mise](https://mise.jdx.dev). mise installs the tools that `mise.toml` pins, Colima and the Docker CLI included.
- direnv, to load `.envrc.local` into your shell. The tasks also read that file without direnv.
- A secret manager with a provider in the External Secrets Operator 2.14.
- A public address for that secret manager on TCP port 443. The operator in `dev-cp` cannot reach private address ranges.
- A command-line client for the secret manager. It reads and writes one value for each remote key.

## Prepare the Mac once

1. Clone the repository. Change to its directory.
2. Run `mise trust`. Then run `mise install`.
3. Create the root CA, one intermediate CA for each SPIRE server of `dev-cp`, and the root certificate in your secret manager.
   `dev-cp` runs two SPIRE servers, so it needs two intermediates.
   Follow steps 1 to 3 of [Keys](../README.md#keys).
   Keep the root CA bundle where the cluster access token cannot read it.
4. Copy `.envrc.local.example` to `.envrc.local`. Replace each placeholder.
   Git ignores `.envrc.local`.
5. Run `direnv allow`, if you use direnv.

`.envrc.local` holds these values:

| Value | Purpose |
| --- | --- |
| `POC_SECRET_TOKEN_CMD` | Prints the read-only access token of one cluster. The command gets the cluster name as `$1` |
| `POC_SECRET_STORE_PROVIDER` | The provider blocks of SecretStore `poc-secrets`, as one JSON object with a key for each cluster that has a store |
| `POC_KMS_ITEM` | The item that holds the KEK of each cluster and the TLS key of `kmsd`, as one word with no slash |
| `POC_SECRET_READ_CMD`, `POC_SECRET_WRITE_CMD` | Read and write one remote key on the Mac. Give them a write identity, not the cluster access token |
| `POC_OPERATOR_KEY` | The prefix of the remote keys that hold the operator key |
| `POC_ROOT_CA` | The `<item>/<section>` of the root CA, with the fields `key` and `cert`. Only the owner reads the key, through `pki:rotate-intermediate` |
| `POC_APPROVER_KEY` | The prefix of the remote keys that hold the approver keys |
| `POC_APPROVER` | The ID of the approver that signs each publish and each gate run. It has no default |
| `POC_RECOVERY_ITEM` | The item that holds the five recovery seeds, as one word with no slash |
| `POC_RECOVERY_SIGNERS` | Three recovery indices that sign a quorum change. The default is `1,2,3` |
| `POC_ROTATE_APPROVERS` | Two platform approver IDs that sign a planned rotation of the signing key of `mgmtd` |
| `POC_ROOT_CA_ITEM` | The item that takes the new root CAs of a root rotation |
| `POC_AUTHOR` | The author name in each set. The default is `harness`. The author never approves its own set |

## Start the key service

Each cluster with the component `admission` encrypts its Secrets in etcd. `rogue` stays plain.
`kmsd` runs on the Mac and holds each KEK in memory. The secret manager stores a copy.
Start `kmsd`. Then make one KEK for each cluster:

```sh
mise run kms:serve -- start
mise run kms:create-kek -- --all
```

`kms:create-kek` stores each KEK in the secret manager through `POC_SECRET_WRITE_CMD`.
Run both commands once on a new Mac, before `harness:up`.
After a Mac restart, run only `mise run kms:serve -- start`.
Run it before `harness:up` or `hostsvc:serve`.
[Encryption at rest](../README.md#encryption-at-rest) gives the details.

## Start the PoC

```sh
mise run harness:up
```

`harness:up` starts the VM with `vm:up` and checks the tool versions.
It then creates `management`, `dev-cp` and `rogue` through the host service, and builds the images.
Then it runs these eight steps in order:

| Step | Command | What it does |
| --- | --- | --- |
| 1 | `CELL_UP_SKIP_LINK=1 CELL=management mise run cell:up` | Prepares the management plane |
| 2 | `CELL=management LINK_ONLY=mgmt-api mise run cell:link` | Starts `mgmtd` |
| 3 | `CELL=dev-cp mise run cell:up` | Prepares the environment control plane, its two SPIRE servers and their datastore |
| 4 | `CELL=management LINK_ONLY=mgmt-api mise run cell:link` | Adds the root of `dev-cp` to `mgmtd` |
| 5 | `mise run portal -- request --cell dev-cell-1 --cell dev-cell-2` | Asks for the two cells |
| 6 | `mise run portal -- wait --cell dev-cell-1 --cell dev-cell-2` | Waits until both cells are valid |
| 7 | `CELL=management mise run cell:link` | Creates the central Argo CD view, the telemetry gateway and the mesh view |
| 8 | `mise run bundle -- publish --target dev-cp --target dev-cell-1 --target dev-cell-2 --wait` | Publishes a signed bundle set to each cluster |

Step 3 connects the secret store of `dev-cp` with `POC_SECRET_TOKEN_CMD`.
Only `dev-cp` has a store. The other clusters hold no token.
Without that value, step 3 prints `CELL=dev-cp mise run secrets:connect` once a minute.
Run that command in a second shell.
If a second cluster gets a store, add its block to `POC_SECRET_STORE_PROVIDER`.
Make `POC_SECRET_TOKEN_CMD` print the token of that cluster.

### The operator key

Step 3 stops when `management` has no operator key.
On a new `management` cluster, this always happens.
The operator key signs local revocations, and each Mac has its own key.
[Operator key](../README.md#operator-key) describes it.

On the first setup on this Mac, create the key:

```sh
mise run operator:create-key
```

After a rebuild on the same Mac, restore the key that the secret manager holds:

```sh
mise run operator:restore-key
```

`operator:restore-key` compares the key with `build/operator/key.env`, and then writes ConfigMap `mgmt-system/operator-pub`.

Next, run the commands that `harness:up` printed when it stopped, in the same order.
These are steps 3 to 8 of the table above.
Run `mise run operator:check-key` after step 4. It prints `"match":true` when every pin holds the key.

### The approver keys

A cell takes a bundle set only with an approval from a person.
The last step of `harness:up` publishes a set for each cell, so it needs the approver keys first.
[Approvals in the cell](../README.md#approvals-in-the-cell) describes the rules.

On the first setup on this Mac, make at least two approvers, and give two of them the role `platform`:

```sh
mise run approver:create-key -- --id approver-a --role platform
mise run approver:create-key -- --id approver-b --role platform
mise run approver:create-key -- --id approver-c --role app
```

Each seed goes to the secret manager through `POC_SECRET_WRITE_CMD`, and no file holds it.
`build/approvers/keys.env` holds the public keys.

`harness:up` stops before the final publish while `mgmtd` holds no approver directory.
Make the directory once:

```sh
mise run approvers -- init
```

Then run the other commands that `harness:up` printed.

Set `POC_APPROVER` in `.envrc.local` to one approver ID, for example `approver-a`.
Then `bundle -- publish` and the gates sign each set with that approver.
Without `POC_APPROVER`, the publish exits with status 3, and the set stays pending.
Run `mise run approver:check-key` afterwards. It prints `"match":true` when each seed fits `keys.env` and the directory.

After a rebuild on the same Mac, `harness:up` restores the directory from `build/approvers/directory.json`.
Run `mise run approvers -- restore` when that file is absent and a live cell holds the directory.

### The recovery keys

Five recovery keys protect the key sets of the PoC.
Three of the five keys sign a root change. They also sign an emergency removal of a key and a raise of the epoch.
[Key sets and recovery](../README.md#key-sets-and-recovery) describes the rules.
Set `POC_RECOVERY_ITEM` and `POC_RECOVERY_SIGNERS` in `.envrc.local` first.

Make the five keys once, after the approver keys:

```sh
mise run recovery:create-key -- --index 1
mise run recovery:create-key -- --index 2
mise run recovery:create-key -- --index 3
mise run recovery:create-key -- --index 4
mise run recovery:create-key -- --index 5
```

Each seed goes to the secret manager through `POC_SECRET_WRITE_CMD`.
`build/recovery/keys.env` holds the public keys.
Then make the key sets of `mgmtd`:

```sh
mise run keysets -- init
```

Run `mise run recovery:check-key` afterwards. It prints `"match":true` when each seed fits `keys.env` and the recovery set of `mgmtd`.
On a Mac that already has `build/recovery/keys.env`, `mise run recovery:restore-key` checks each seed against it.
Each cell and `dev-cp` take the sets with their next `cell:up`, as [Key sets and recovery](../README.md#key-sets-and-recovery) describes.

### Check the health

```sh
mise run harness:status
```

The task prints one JSON object for each cluster, and exits with status 1 when a value is bad.
The `telemetry` value can read bad for up to 5 minutes after a start. Run the task again after 5 minutes.
[Operator status and logs](../README.md#operator-status-and-logs) describes each field.

## How long it takes

| Part | Time |
| --- | --- |
| Step 1, `management` | 326 seconds on 2026-11-26 |
| Step 3, `dev-cp`, until the stop at the operator key | 330 seconds on 2026-11-26 |
| First run of `harness:up`, until that stop | 835 seconds on 2026-11-26 |
| Clean `harness:up` with both cells, on 2026-11-18 | 1,674 seconds, about 28 minutes. Later milestones added components, so a clean run now takes longer |
| `harness:up` again on a healthy harness | 181 to 214 seconds |
| `harness:status` | About 2 minutes |

[Size and time](../README.md#size-and-time) holds every measurement.

## Open the UIs

Each task below runs until you press Ctrl-C. Run each one in its own shell.
While a task of `management` runs, every pod on the VM can reach its page through `host.docker.internal`.

| UI | Command | Address | Sign-in |
| --- | --- | --- | --- |
| Central Argo CD view | `mise run view:ui` | <http://127.0.0.1:8090> | None. The view is read-only |
| Grafana | `mise run obs:password \| pbcopy`, then `mise run obs:ui` | <http://127.0.0.1:3300> | User `admin`, with the copied password |
| Kiali | `mise run mesh:ui` | <http://127.0.0.1:20001/kiali> | None. The view is read-only |
| Argo CD of one cell | `mise run cell:ui` | <http://localhost:8080> | None |

`cell:ui` serves `dev-cell-1` by default. Run `CELL=dev-cell-2 mise run cell:ui` for the other cell.

### Central Argo CD view

The Applications of each cell appear in the namespaces `dev-dev-cell-1` and `dev-dev-cell-2`.
Each cell agent dials the relay in `dev-cp`, and `management` connects to no cluster.
`cell-proxy` admits an agent only with the SPIFFE ID `spiffe://dev.env.poc.internal/cell/<cell>/argocd-agent`.
The agent accepts only `spiffe://mgmt.poc.internal/argocd/principal`.
A refresh in this UI fails with a permission error, because the view is read-only.
The `agents` field of `harness:status` lists the agents with an open stream.
[Central Argo CD view](../README.md#central-argo-cd-view) gives the details.

### Grafana

Grafana holds eight dashboards in the folder `Cell identity PoC`. Open `Dashboards`. Then open that folder.
Each dashboard answers one question:

- **Cell health overview:** is each cell valid, connected and in step with its spec?
- **Islands and revocation:** which layer lost its upstream, and how long ago?
- **Argo CD and bundle sets:** does each cluster run the signed set?
- **SPIFFE and SPIRE:** does attestation work, and when does each trust anchor expire?
- **Telemetry pipeline:** does each sender reach the store?
- **Mesh and Kiali:** does the mesh use mTLS and answer requests?
- **Work and provisioning steps:** does the work queue move?
- **Refusals across the PoC:** which service refuses requests, and why?

Twenty-two alert rules sit in the folder `Cell identity PoC alerts`. They send no notification. The dashboards are read-only, so a change in the UI does not persist.
[Dashboards and alert rules](../README.md#dashboards-and-alert-rules) gives the details.

For a quick check, open Explore. Choose the Prometheus data source. Run this query:

```promql
sum by (sender_cluster, attribute) (cellproxy_gateway_attribute_overwrites_total)
```

Each cluster sends its telemetry through the telemetry gateway in `management`.
The gateway sets the source attributes from the verified SPIFFE ID of the sender, for example `spiffe://dev.env.poc.internal/cell/dev-cell-1/otel`.
These attributes are `k8s.cluster.name`, `platform.plane`, `platform.cell` and `deployment.environment.name`.
The counter rises only when a sender claims values that differ from its verified ID.
Prometheus keeps `platform_cell` and `platform_plane` as labels. Use them to select one cell or one plane.
[Telemetry store](../README.md#telemetry-store) gives the details.

### Kiali

Kiali shows `dev-cell-1` and `dev-cell-2` as two separate clusters, each with its own mesh.
Each cell opens a tunnel to `management` through the relay in `dev-cp`, with the ID `spiffe://dev.env.poc.internal/cell/<cell>/mesh-view`.
The tunnel accepts only the server ID `spiffe://mgmt.poc.internal/kiali`, and it allows only reads.
The page shows no Istio version, and the Kiali log reports a failed port forward. Both are expected.
Run `mise run mesh:status` to see the state of each tunnel.
[Mesh view](../README.md#mesh-view) gives the details.

### SPIRE server in dev-cp

List the agents that attested to the SPIRE server of `dev-cp`:

```sh
mise x -- kubectl --context kind-dev-cp -n spire-system exec spire-server-0 -c spire-server -- \
  /opt/spire/bin/spire-server agent list -socketPath /run/spire/sockets/api.sock
```

A cell agent has an ID of the form `spiffe://dev.env.poc.internal/spire/agent/cluster_jwt/<cell>/<pod UID>/<nonce hash>`.
Each attestation gives a new agent ID. Run `entry show` instead of `agent list` to see the workload IDs.
`dev-cp` runs two SPIRE servers, `spire-server-0` and `spire-server-1`, on one PostgreSQL datastore. Each pod lists every agent.
[SPIRE high availability](../README.md#spire-high-availability) gives the details, and the steps that move a live harness to two servers.

## Stop and rebuild

Delete all five clusters. Then stop the VM:

```sh
mise run harness:down
mise run vm:down
```

After a restart of the VM or the Mac, the clusters can come back with new node addresses, or their workloads can stay broken.
Start the VM first, then run `mise run harness:readdress --check` and `mise run harness:status`.
When the workloads are healthy and only the node addresses moved, run `mise run harness:readdress`.
When the workloads did not recover, rebuild.
`harness:down` reads the clusters through Docker, so the VM must run:

```sh
mise run vm:up
mise run harness:down
mise run harness:up
```

`harness:up` then stops at the operator key. Run `mise run operator:restore-key`.
Then continue as [The operator key](#the-operator-key) describes.
The approver directory comes back from `build/approvers/directory.json`, as [The approver keys](#the-approver-keys) describes.
After a rebuild of `management`, `mgmtd` holds no key sets, and the cells still hold theirs. A cell never takes a lower version, so `mgmtd` stays behind.
Run `mise run mgmt:resume` once `mgmtd` runs. The task raises the epoch with three recovery keys. It restores the key sets and the approver directory from `build/`. Then it waits until `mgmtd` is not behind.
It reads the seeds of `POC_RECOVERY_SIGNERS`, as [Back up and restore](../README.md#back-up-and-restore) describes.
`mise run vm:up` runs the check when it starts the VM.
[Restart of the VM](../README.md#restart-of-the-vm) describes both results of a restart and what the repair does.

A Mac sleep of more than about 30 seconds lets the agent SVIDs expire, because their lifetime is 1 minute.
Keep the Mac awake while you use the PoC. [SVID lifetimes and sleep](../README.md#svid-lifetimes-and-sleep) gives the repair steps.

## Problems and fixes

| Message | Cause and fix |
| --- | --- |
| `ConfigMap mgmt-system/operator-pub in management is absent` (step 3) | `management` has no operator key. See [The operator key](#the-operator-key) |
| `mgmt-api render: ConfigMap mgmt-system/operator-pub is absent, so mgmtd adopts no local revocation` (step 2) | Expected on a new `management`. `harness:up` continues, and step 3 then stops at the operator key |
| `mgmtd-0 is not Ready, so the key files and the dev root of the host service stay as they are` (step 2) | Expected on a new `management`. `harness:up` continues, and step 4 runs the same link again |
| `build/operator/key.env exists, so an operator key exists` | This Mac created a key before. Run `mise run operator:restore-key` |
| `build/operator/key.env is absent, so no earlier operator key is known` | This Mac has no key yet. Run `mise run operator:create-key` |
| `Run in a second shell: CELL=dev-cp mise run secrets:connect` | `POC_SECRET_TOKEN_CMD` is not set. Run the command in a second shell |
| `kmsd does not run, or its control socket does not answer. Run: mise run kms:serve -- start` | The key service is down. Run the command in the message |
| `kmsd holds no KEK for <cluster>. Run: mise run kms:create-kek -- --all` | A cluster has no KEK yet. Run the command in the message |
| `no params found for policy binding` from `kubectl` | The namespace has no NetworkPolicy `default-deny`. Add it. [Runbook: least privilege](../README.md#runbook-least-privilege) gives the steps |
| `mgmtd holds no approver directory, and build/approvers/directory.json does not exist` | The owner makes the directory once. See [The approver keys](#the-approver-keys) |
| `sign needs --as <id>, or POC_APPROVER in .envrc.local`, or `bundle -- publish` exits with status 3 | `POC_APPROVER` is not set. Set it in `.envrc.local`. The set stays pending until an approver signs it |
| `approval_missing` with the detail `self` | The approver is the author of the set. Use another approver, or change `POC_AUTHOR` |
| `mgmtd holds no recovery set. Make the key sets with: mise run keysets -- init` | The key sets do not exist yet. See [The recovery keys](#the-recovery-keys) |
| `state_behind` from `mgmtd` after a restore or a rebuild | `mgmtd` holds a state below a mark that a cell or envd reports. Run `mise run mgmt:resume` |
| `FAIL: <tool> is <version>, expected <version>` | A tool version differs from `harness/versions.env`. Run `mise install` |
| `harness:down` fails with a Docker error after a restart | The VM does not run. Run `mise run vm:up` first |
| `cell_needs_step: cell <cell> has no cluster` | Only the portal creates a cell. Run the portal command in the message |
| `Secret spire-system/spire-upstream holds no intermediate-cert-<n>` | A SPIRE server has no intermediate of its own. The owner runs `CELL=dev-cp mise run pki:rotate-intermediate -- --all` |
| `telemetry` is bad in `harness:status` | The collectors retry for up to 5 minutes after a start. Run `harness:status` again after 5 minutes |
