# cell-identity-poc

A proof of concept for identity between a management plane, cell control planes and cells,
with no shared credentials. Each plane runs in its own Kubernetes cluster.

The first milestone is the base cell: one cluster with Argo CD, Istio, network policy and an
OpenTelemetry collector. Every later plane starts from this base.
`docs/design/base-cell.md` describes it.

New to the PoC? [Get started](docs/getting-started.md) takes a clean Mac to the web UIs.

## What the PoC shows

![The management cluster, dev-cp and three cells in a Colima VM, with a host service on the Mac](docs/images/poc-architecture.svg)

Five kind clusters run in one Colima VM on a Mac. Each connection goes up a layer, and the
management plane connects to no cluster. A host service on the Mac acts as the cloud provider. The
markers match this list:

1. The portal requests two new cells, and `dev-cp` creates them. The cell controller acts only on
   a step that the management plane signs.
2. Each cell's `celld` registers and authenticates. The `cluster_jwt` attestor checks a
   pod-bound token against the cell's keys in a signed record.
3. Both cells appear valid in the management plane. The management plane reads each cluster's keys
   itself, and checks a second proof that `dev-cp` cannot make.
4. `dev-cp` and the management plane reject a rogue cell and a man in the middle. The rogue
   cluster's keys are in no record, and TLS interception fails at every hop.

- **I:** island mode at both levels. If the management plane or `dev-cp` goes away, cells keep
  their identities and their last good state.
- **V:** a read-only central view in the management plane. It shows the Argo CD state of both
  cells, and it cannot change a cell.

`docs/design/poc-scope.md` gives the build scope. `docs/design/target-architecture.md` gives
the full design.

## What you need

- A Mac with Apple silicon and macOS 26 or later.
- git, to clone the repository.
- mise. It installs every tool at the version that `mise.toml` pins, Colima, Lima and the Docker
  CLI included. Run `mise trust` once in the checkout, because mise does not load an untrusted
  `mise.toml`.
- 14 CPUs, 40 GB of memory and 120 GB of disk for the Colima VM `poc`.
- A secret manager with a provider in the External Secrets Operator 2.14. The operator must reach
  it on a public address over TCP port 443, because its NetworkPolicy blocks private ranges.
  The secret manager holds the CA keys, as [Keys](#keys) describes.
- direnv is optional. After `direnv allow`, it loads `.envrc.local` in the checkout. Without it,
  `secrets:connect` and `pki:rotate-intermediate` read `.envrc.local` themselves.

## Set up the cell

Follow these steps for the first setup:

1. Run `mise trust` and `mise install` in the checkout.
2. Create the keys and `.envrc.local`, as steps 1 to 4 of [Keys](#keys) describe.
   The SPIRE servers in `dev-cp` cannot start without them.
3. Create the clusters:

   ```sh
   mise run harness:up
   ```

4. On a new `management` cluster, step 3 of `harness:up` stops, because `management` has no operator key.
   On the first setup on this Mac, run `mise run operator:create-key`.
   After a rebuild on this Mac, run `mise run operator:restore-key`.
   Then run the commands that `harness:up` printed, in the same order.
   Run `mise run operator:check-key` after the second `mgmt-api` link. [Operator key](#operator-key) describes the key.
5. Check the clusters:

   ```sh
   mise run harness:status
   ```

Step 5 of [Keys](#keys), `secrets:connect`, needs the cluster, so it comes during or after `harness:up`.

The `telemetry` value of `harness:status` can read bad for up to 5 minutes after a start or a restart.
The collectors log export errors until the gateway exists, and `obs:uplink-status` counts the errors of the last 5 minutes.
The task then exits with status 1 and says to wait. Run it again after 5 minutes.

With `POC_SECRET_TOKEN_CMD` in the environment, `harness:up` connects the secret store of `dev-cp` itself.
Without it, the `cell:up` of `dev-cp` prints this command once a minute while the SPIRE server waits for its keys.
Run it in a second shell:

```sh
CELL=dev-cp mise run secrets:connect
```

`harness:up` first runs `harness:preflight`, which starts the Colima VM and checks the tool versions.
It then creates `management`, `dev-cp` and `rogue` through the host service, and builds the images with `mise run images`.
After that it runs `cell:up` for `management` and `dev-cp`, the clusters that have components and no `cell-identity` set in `harness/topology.yaml`. The `rogue` cluster has no components.
The two cells have no `cell:up` step. `harness:up` asks the portal for them, as [Provisioning](#provisioning) describes.
`harness:up` handles the clusters in topology order, so `dev-cp` is ready before the cells. The `cell-identity` render of each cell reads the trust bundle from the SPIRE server in `dev-cp`.
`cell:up` applies the bootstrap set, publishes the bundles and waits until Argo CD reports every Application as Synced and Healthy at the published revision.
In `dev-cp`, that wait also runs `secrets:connect` once, or prints the command above, while the secret store is not connected.
In a cluster with a signed state, `cell:up` skips the bootstrap apply and the root apply, and runs `mise run bundle -- publish --target <cluster> --wait` for the cluster instead.
Then `cell:up` applies the harness components, for example `cell-identity`, and waits for their rollout.
Last, `cell:up` runs the link phase of a cluster with link components, as [Central Argo CD view](#central-argo-cd-view) describes.
`harness:up` sets up `management` first with `CELL_UP_SKIP_LINK=1`.
It runs `CELL=management LINK_ONLY=mgmt-api mise run cell:link` after `management`, and again after `dev-cp`.
The second run adds the `dev-cp` root, so `mgmtd` admits `envd`.
The full `CELL=management mise run cell:link` runs after both cells are valid.
Harness components stay outside every Argo CD Application. A bundle can still write to their namespace, as the residual limits in `docs/design/poc-scope.md` say.
`cell:verify` runs the checks of one cluster and prints PASS or FAIL for each.
`harness:verify` runs `cell:verify` on each cluster with components, and prints one line for each cluster at the end.
`harness:status` answers the wider question "is the PoC healthy". [Operator status and logs](#operator-status-and-logs) describes it.

`harness:up` stops at the first step that fails, so a failure in `dev-cp` also stops the cells.
It then prints the commands for the steps that did not run. Fix the cause. Then run these commands in this order:

```sh
CELL_UP_SKIP_LINK=1 CELL=management mise run cell:up
CELL=management LINK_ONLY=mgmt-api mise run cell:link
CELL=dev-cp mise run cell:up
CELL=management LINK_ONLY=mgmt-api mise run cell:link
mise run portal -- request --cell dev-cell-1 --cell dev-cell-2
mise run portal -- wait --cell dev-cell-1 --cell dev-cell-2
CELL=management mise run cell:link
mise run bundle -- publish --target dev-cp --target dev-cell-1 --target dev-cell-2 --wait
```

`mgmtd` signs the records of the cells, and `envd` delivers them to `dev-cp`.
A `cell:up` of `dev-cp` leaves the records and the server config unchanged.

The `CELL` variable picks the cluster for the `cell:*` tasks. The default is `dev-cell-1`.
An unknown name fails with a list of the known cells. For example, `CELL=dev-cell-1 mise run cell:up` sets up `dev-cell-1` only.
`cell:up` of `management` also runs its link phase, which needs `dev-cp` and each cell of `VIEW_CELLS`.
When one of them is missing, `cell:up` stops before its first apply and prints the command.
To set up the base cell of `management` alone, run `CELL_UP_SKIP_LINK=1 CELL=management mise run cell:up`.

## Provisioning

The harness creates a cell only through the portal. The portal stand-in is `mise run portal`. A request is one signed step for each cell, and
the host service runs the step. It creates the cluster, admits it in `dev-cp` and bootstraps it. A cell exists only after its step ran.

```sh
mise run portal -- request --cell dev-cell-1 --cell dev-cell-2
mise run portal -- wait --cell dev-cell-1 --cell dev-cell-2
```

The request asks only for cells that are not requested yet. A cell that is requested already counts as a success, so you can run the request again.
The wait polls until each cell is valid. It prints the state of each step and the path of the step log.
The two cells run one after the other, because the host service runs one step at a time. Allow up to 75 minutes for both.
During that time, make no change to the checkout, and run no `mise run images`. The image digests are part of the files that the request signs. The host service refuses a step when the files of `cell:up` differ from the ones that the request signed.
`mise run hostsvc:serve -- steps` lists the steps, and `mise run hostsvc:serve -- log --step <id>` prints the log of one step.

`CELL=<cell> mise run cell:up` of a cell that is absent fails with the portal command. It never creates a cell.
A step that ends `failed`, `failed_final`, `refused` or expired needs `mise run portal -- retry --cell <cell>`.
The portal is not a security boundary, because the Mac user can still run `kind create cluster`.

A `gate:m6:provision` run deletes both cells and creates them again through one portal request. It writes the marker `build/gate/m6-provision`
first. A run that stops early leaves the marker, and `gate:m6` then fails its check.
Run `mise run gate:m6:repair` to restore the cells. It requests each cell that is not requested and waits until both are valid. Then it links `management`,
signs one bundle set for each cell and removes the marker. The repair takes about as long as the first creation. `gate:m6:repair` and `gate:m6:provision` change the cells,
so run them alone.

### Portal commands

| Command | What it does |
| --- | --- |
| `mise run portal -- request --cell <cell>... [--wait]` | Asks for cells. A cell that is requested already counts as a success. |
| `mise run portal -- wait --cell <cell>...` | Polls until each cell is valid. It prints each change of the step state. |
| `mise run portal -- withdraw --cell <cell>...` | Retires the cells and cancels their steps. Run `CELL=<cell> mise run cell:down` after it. |
| `mise run portal -- recreate --cell <cell> [--wait]` | Asks for a cell again after you delete its cluster. |
| `mise run portal -- retry --cell <cell> [--force] [--wait]` | Signs a new step for a cell whose step failed, expired or got a refusal. It refuses while a stage runs, unless you add `--force`. |
| `mise run portal -- cancel --cell <cell>` | Ends the open step of a cell. |

### Stages of a step

The host service runs three stages for each step, one after the other. The stage names are the step states `creating`, `admitting` and `bootstrapping`.

| Stage | What it does | Timeout |
| --- | --- | --- |
| `creating` | Creates the cluster, or keeps a cluster that exists, and reads its node address. | 10 minutes |
| `admitting` | Runs `cell:up` for `dev-cp`, so that the SPIRE server, the relay and the gateway admit the new node address. | 30 minutes |
| `bootstrapping` | Runs `cell:up` for the new cell. | 45 minutes |

A stage that fails gives the state `failed`. The cell controller sends the step again at its `retryAt` time, 5 minutes later. `harness:status` says to wait until then. After 3 attempts the state is `failed_final`. Then run `mise run portal -- retry --cell <cell>`.
The host service writes a heartbeat every 30 seconds while a stage runs.
`mise run hostsvc:serve -- steps` prints the status of each step as one JSON line. It does not print the whole journal.
`mise run hostsvc:serve -- log --step <id>` prints the log of one step, and `--follow` goes on until the stage ends.
The log has one header line for each stage run, with the stage, the attempt and the start time.

Each admit stage restarts the SPIRE server and the gateway of `dev-cp`.
For a few minutes after it, `harness:status` can show `status_stale` for a cell that was valid before.
This clears by itself. Wait up to 5 minutes before you act on it.
Two new cells provision one after the other, because the host service runs one stage at a time.

### Runbook: provisioning

Read the state of a step with `mise run hostsvc:serve -- steps` and `mise run mgmt -- status`.
A refusal shows as the reason `step_invalid` in `step-status`, with a `detail`. The log of the cell controller names the same detail in the message `step refused`.
The host service writes at most one refusal line for each reason in 10 seconds.

| Detail | Meaning | What to do |
| --- | --- | --- |
| `signature_invalid` | The verifier does not trust the signature. Its pinned key differs from the key that signed the step. | Run `mise run hostsvc:serve -- sync`. After a key rotation, wait for the re-signed step. Then run `mise run portal -- retry --cell <cell>`. |
| `payload_invalid`, `env_mismatch`, `cell_unknown`, `cluster_mismatch` | The step does not match the environment, the catalog or the topology of this checkout. | Read the step with `mise run hostsvc:serve -- steps`. Run `mise run portal -- retry --cell <cell>` after you fix the checkout. |
| `expired`, `not_yet_valid` | The clock of the verifier is outside the life of the step. | Compare the clocks of the Mac and the VM. Then run `mise run portal -- retry --cell <cell>`. |
| `bootstrap_mismatch` | The files of `cell:up` or the image digests changed after the request. | Change no file and no image during a step. Run `mise run portal -- retry --cell <cell>`, which signs the new digest. |
| `step_conflict` | The host service holds another step with this ID or for this cell. | Run `mise run hostsvc:serve -- steps`, then `mise run portal -- cancel --cell <cell>` for the step that you do not want. |
| `step_unindexed`, `step_missing` | The newest spec does not list the step, or the envelope is not in `cell-steps`. | Someone withdrew, cancelled or replaced the request. Run `mise run portal -- recreate --cell <cell>`. |
| `revision_old` | The spec in `cell-steps` is older than the newest spec that the cell controller read. The controller keeps that revision in memory. | `sync` does not change it. Run `mise run mgmt -- status`. When `restoreActive` is true, run `mise run mgmt -- restore --revision latest`. If the detail stays, run `mise run hostsvc:serve -- restart`. It pins the cell controller again and restarts its pod. |
| `spec_behind` | The host service knows an older spec than the step needs. `mgmtd` pushes the spec, so this clears by itself. | Wait 2 minutes. If it stays, run `mise run hostsvc:serve -- sync`, or `CELL=management LINK_ONLY=mgmt-api mise run cell:link`. |
| `cell_needs_step` | A command tried to create a cell directly. Only a signed step creates a cell. | Run `mise run portal -- request --cell <cell> --wait`. |
| `journal_corrupt` | `journal.json` of the host service does not parse. The host service refuses every step. | Run `mise run portal -- retry --cell <cell>` or `mise run portal -- cancel --cell <cell>` for each open cell. Then run `mise run hostsvc:serve -- steps --reset`. The reset works only for a corrupt journal. |
| `interrupted` | The host service stopped, or the Mac slept or logged out, while a stage ran. | Wait for the first spec push of `mgmtd`, usually within 1 minute. The step then runs again at the next poll of the cell controller. If `mgmtd` cannot reach the host service, the step waits. Run `mise run mgmt -- status` to check `mgmtd`. |
| `timeout` | A stage ran past its limit. | Read the step log, fix the cause, then run `mise run portal -- retry --cell <cell>`. |
| `stage_failed` | A stage exited with an error. | Read the step log, fix the cause, then run `mise run portal -- retry --cell <cell>`. |

A stuck stage shows in `harness:status` as a heartbeat older than 2 minutes, or a stage past its timeout plus 5 minutes.
Run `mise run hostsvc:serve -- restart --force`. It ends the stage, and the cell controller sends the step again.
Without `--force` the restart refuses while a stage runs.

In the admit stage, the `dev-cp` store can have a gap: the records of the gateway lag behind `mgmtd`.
`cell:verify` of `dev-cp` then names the record or the store. Run `mise run gw:reset` only when it reports a store error. Otherwise wait for `envd` to sync.

A command that needs a cluster can print that another process holds the lock of that cluster.
The message names the process and the step. Wait until it ends, or stop it with the `kill` command in the message, and run your command again.

`mise run portal -- cancel --cell <cell>` ends the open step. `mise run portal -- retry --cell <cell>` signs a new one.
A retry never runs a step twice at the same time. A cancelled, retried or withdrawn step does not run again.

Carry-over cases:

- If you withdraw a bound cell and request it again before its staged drop, the cell keeps an open step. Run `mise run portal -- recreate --cell <cell>`.
- A crash can leave an orphan process group. It happens between the start of a child process and the write of its group ID, or with a corrupt journal. Find it with `ps`. Stop it by its process group ID.
- An ended step can leave a half-built cell. Check the cell, then run `CELL=<cell> mise run cell:down`.
- A request for a cell that is still bound keeps its step open until it expires, because each bind gives `already_bound`. `mise run portal -- cancel --cell <cell>` ends it.
- Two new cells provision one after the other. The second cell waits in `queued` until the first step ends.

Mac sleep and logout: a sleep stops the clock of the VM, and the VM clock differs from the Mac clock after it. `harness:status` compares each time with the right clock.
A logout stops the host service and its stage. The step shows `failed` with `interrupted`. Start the service with `mise run hostsvc:serve -- start`.

An `mgmtd` image rollback after M6 needs `mise run mgmt -- reset-state`, then the commands that `reset-state` prints, which request each live cell.
An older `mgmtd` refuses a stored spec that holds steps, so the state must go.

Rebuild a cell with the commands in [Rebuild one cluster](#rebuild-one-cluster). Rebuild `management` with `dependents_of management`, as the same section lists.
The rebuild drill of `management` ran on 2026-11-18 with the commands of `dependents_of management`. It took 23 minutes 35 seconds from `cell:down` to the first `harness:status` that exited 0, and the first `harness:status` failed only on collector export retries.

## Rebuild one cluster

A rebuilt cluster can get a new node address from Docker, and a rebuilt cell gets a new service account key.
Renders read both facts once, so the other clusters keep the old values until they render again.
`cell:verify` compares the deployed values with the host service, and it prints the command to run when they differ.

Renders copy values from other clusters, so a rebuild needs these commands in this order.
The table also covers a new root that no one planned. For a planned change of the root of `management`, run `mise run mgmt:rotate-ca`, which keeps the old and the new root side by side.


| Rebuilt cluster | Then run | Reason |
| --- | --- | --- |
| `management` | `mise run hostsvc -- up --only management`, `CELL_UP_SKIP_LINK=1 CELL=management mise run cell:up`, `CELL=management LINK_ONLY=mgmt-api mise run cell:link`, `CELL=dev-cp mise run cell:up`, `mise run approvers -- restore` (`mise run mgmt:resume` when `build/keysets/recovery.json` exists), `mise run portal -- request` and `mise run portal -- wait` for each live cell, `CELL=<cell> mise run cell:up` for each live cell, `CELL=management mise run cell:link` | The relay targets the node address of `management`. The uplinks and the cells hold its root, so each cell runs `cell:up` again. `dev-cp` reads the signing key of `mgmtd`, so `mgmt-api` links before it. A new `mgmtd` has no request, so run the portal request again. A request for a cell that exists skips its creation. A new `mgmtd` also holds no approver directory, so `approvers -- restore` runs before each `cell:up` of a cell. |
| `dev-cp` | `CELL=dev-cp mise run cell:up`, `CELL=management LINK_ONLY=mgmt-api mise run cell:link`, `cell:up` and `cell:restart` for each live cell, then `CELL=management mise run cell:link` | The cells and the link phase hold the node address of `dev-cp`. `mgmtd` admits `envd` by that address and by the root of `dev-cp`, so `mgmt-api` links before the cells. |
| a cell | `CELL=<cell> mise run cell:down` while the cluster exists, `mise run portal -- recreate --cell <cell> --wait`, `CELL=management mise run cell:link` | A new cluster has a new node address and new keys. The step admits the address in `dev-cp`. The bind proves the new keys, and `mgmtd` publishes the record of the cell to the registries of the views. |
| the state of `mgmtd` is lost, or an older backup of it needs a restore | `mise run mgmt:restore-state -- --from <name>` for a backup, or `mise run mgmt -- reset-state` for an empty state, then `mise run mgmt:resume` | A restored `mgmtd` is behind a mark that a cell or envd reports. The quorum raises the epoch, and the task restores the key sets and the directory. See [Back up and restore](#back-up-and-restore) |
| the store of the cell gateway is lost or corrupt, or a backup of it needs a restore | `mise run gw:restore -- --from <name>`, or `mise run gw:reset` for an empty store | The restore raises the queue epoch and keeps the local revocations. `gw:reset` starts empty, and envd fills the store again. See [Back up and restore](#back-up-and-restore) |
| the root of `dev-cp` changes | `mise run pki:rotate-root` | The quorum signs the key sets, and the cells take the roots from them. No cell render is needed. See [Rotate the root of dev-cp](#rotate-the-root-of-dev-cp) |
| the host service restarts, or the root of `management` changes | `mise run hostsvc:serve -- restart` | The service makes a new TLS key at each start. It trusts only the root that it read at start. The command links `mgmt-api` again. Then it runs `CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up` when `dev-cp` exists, so the cell controller gets the new pin. It refuses while a step runs a stage, unless you add `--force`. |

After a rebuild of `management`, `mgmtd` holds no approver directory, and `harness:up` runs `mise run approvers -- restore` from `build/approvers/directory.json`.
When the cells hold key sets, `mise run mgmt:resume` also restores the key sets, as [Back up and restore](#back-up-and-restore) describes.
After a rebuild of a cell, `CELL=<cell> mise run cell:up` writes the pin of the current directory for the new cell.
`cell:verify` fails when the pin does not parse, or when it is above the directory that `celld` holds.
The pin may lag behind the directory of `mgmtd`, so the check of the `cell-identity` objects leaves out the data of ConfigMap `approvers-pin` and its digest annotation.
It also leaves out the same annotation in the pod template of `celld`. It compares every other field of those objects, and every other object.

A cluster that ran the M7 bundle store needs `mise run images`, then `CELL=<cluster> mise run cell:up`. The command replaces the old store probe and the old store policy, and deletes a store pod that never became Ready.

A restart of the SPIRE server in `management` keeps its root, because the CA key stays on the data volume. It needs none of these commands.
A new data volume in `management` makes a new root, so treat it as a rebuild of `management`.
`mise run harness:status` lists each copy that is out of date, and `cell:verify` prints the command for it.

To rebuild a cell, for example `dev-cell-1`, delete the cluster first. Then ask the portal to create it again.
The step creates the cluster and admits its node address in `dev-cp`. Then `mgmtd` binds the new cell and signs its record,
and `envd` delivers the record before the agent attests:

```sh
CELL=dev-cell-1 mise run cell:down
mise run portal -- recreate --cell dev-cell-1 --wait
CELL=management mise run cell:link
CELL=dev-cp mise run cell:verify
CELL=dev-cell-1 mise run cell:verify
```

To rebuild `dev-cp`, set it up first. Its `cell:up` waits for the SPIRE server, which needs Secret `spire-upstream`.
With `POC_SECRET_TOKEN_CMD` in the environment, `cell:up` runs `secrets:connect` itself.
Otherwise run `secrets:connect` in a second shell while that `cell:up` waits, as [Keys](#keys) describes.
Then render each cell again, because each cell holds the `dev-cp` node address.
The new server has an empty datastore, so it knows no earlier agent.
`cell:restart` restarts `celld` in a cell, so that its agent attests again:

```sh
CELL=dev-cp mise run cell:down
CELL=dev-cp mise run cell:up            # first shell
CELL=dev-cp mise run secrets:connect    # second shell, only without POC_SECRET_TOKEN_CMD
CELL=management LINK_ONLY=mgmt-api mise run cell:link
CELL=dev-cell-1 mise run cell:up
CELL=dev-cell-2 mise run cell:up
CELL=dev-cell-1 mise run cell:restart
CELL=dev-cell-2 mise run cell:restart
CELL=management mise run cell:link
mise run harness:status
```

The last `cell:link` copies the new `dev-cp` root and node address into the central view.

`CELL=dev-cp mise run cell:restart` restarts the SPIRE servers one at a time, and each new server signs a new CA through its intermediate.
Each pod is Ready before the next one stops. The servers keep their datastore, so the agents keep their identities.
On 2026-11-09 the new server pod was Ready about 2 seconds after the old pod stopped. No agent of a cell restarted.
A `cell:restart` of `dev-cp` took 3 seconds from the delete to a Ready new pod. The agents of both cells ran on for 75 seconds after it with no restart, longer than one SVID lifetime.

## Host service and mgmtd

The host service runs on this Mac.
It answers the key requests of `mgmtd` on `127.0.0.1:17443`.
Pods reach it at the address that `host.docker.internal` has in the node container of `management`.

The service accepts one client.
The client must present the SVID `spiffe://mgmt.poc.internal/api` that chains to the live root of `management`.
The service makes a new certificate at each start.
`mgmtd` trusts only the certificate in ConfigMap `hostsvc-pin`.

```sh
mise run hostsvc:serve -- start
mise run hostsvc:serve -- status
mise run hostsvc:serve -- restart
mise run hostsvc:serve -- stop
```

After a change under `internal/hostsvc`, run `mise run images -- mgmtd` before `mise run hostsvc:serve -- restart`.
Otherwise the link of `mgmt-api` in the restart stops with "no mgmtd image", because `build/images.env` is older than the source.

`start` fetches the live root of `management` and writes it to `build/hostsvc/mgmt-root.crt`.
It builds `build/bin/hostsvc` and runs it in the background.
The pid file is `build/hostsvc/serve.pid`, and the log is `build/hostsvc/serve.log`.
`start` fails when another process holds the port.
After a start, the service runs no step until it accepts a spec push from `mgmtd`.
A step waits while `mgmtd` cannot reach the service.
`restart` stops the service, starts it, and links `mgmt-api` again, so `mgmtd` gets the new pin.
`stop` ends only a process with the command line `build/bin/hostsvc serve`.
A logout or a reboot of the Mac stops the service.
The service runs in its own process group, so a Ctrl-C of the task that started it leaves it running.
`harness:down` stops it last.

`mgmtd` runs in namespace `mgmt-system` as StatefulSet `mgmtd`.
The link component `mgmt-api` renders it.
Run the first pass before `dev-cp` exists, and run the link again after the `cell:up` of `dev-cp`:

```sh
mise run images -- mgmtd
CELL_UP_SKIP_LINK=1 CELL=management mise run cell:up
CELL=management LINK_ONLY=mgmt-api mise run cell:link
```

`LINK_ONLY` makes `cell:link` handle one link component and skip the checks of the other clusters.
A link run that stops prints one command for the failed component and for each later one.
`mise run images -- mgmtd` builds one image and changes only its line in `build/images.env`.
`cell:restart` of `management` also restarts `mgmtd`.

Use `mise run mgmt -- status` to read the state of `mgmtd`.
The other arguments are `records`, `pubkey`, `keys --cell <cell>`, `keycheck --cell <cell>`, `restore` and `rotate-key [--stage|--commit|--emergency]`.
`rotate-signing-key` is the argument that also renders the new key. See "Rotate the signing key of mgmtd".
`reset-state` starts `mgmtd` with a fresh state. See "Recover lost management state".
The command prints one JSON line.
When `mgmtd-0` is absent or not Ready, it prints one JSON error line with the link command.
When `kubectl exec` fails and prints nothing, it prints one JSON error line with the exit code.

`cell:verify` of `management` checks the host service copies.
The checks cover the pin, the root, the host address, the `dev-cp` node address, ConfigMap `peer-root` and ConfigMap `mgmt-signing-pub`.
Each failed check prints the command that repairs it.
`mise run gate:m4:repair` starts the host service again and sets the replicas of `mgmtd` and `envd` back to 1.
It also serves the latest spec again, deletes the test namespaces and probe objects of `gate:m4`, and runs `gate:m2:repair`.
With `--check`, it only reports.
`mise run gate:m4` runs the M4 end-to-end tests. Run `mise run images` first.
`mise run gate:m4:rotate` rotates the signing key and prints the attestation gap. Run it alone, after `gate:m4`.
`mise run mgmt:rotate-ca` restarts the host service in both refresh steps.

## Signed records and envd

`mgmtd` signs the spec and the record of each cell. `envd` delivers them to the SPIRE server of `dev-cp`.
`envd` runs in namespace `envd-system` of `dev-cp`, as the harness component `envd`.
It pulls the signed spec from the API of `mgmtd` on node port 31446, and verifies it under the key in ConfigMap `mgmt-spec-key`.
Then it writes the spec and the records to ConfigMap `cell-records` in `spire-system`.
Its Role allows `create` on ConfigMaps, and `get` and `update` on `cell-records` only.

The SPIRE server of `dev-cp` trusts only the key of `mgmtd` in `record_public_keys`.
The pod mounts `cell-records` as an optional volume.
The `cluster_jwt` plugin reloads the records every 10 seconds, and it keeps its marks in `/run/spire/data/cluster_jwt-marks.json`.
Until `envd` writes the ConfigMap, no new agent can attest.
Agents that already run still renew their SVIDs.

The bind listener of the cell gateway in `dev-cp` takes the bind requests of the cells on node port 30451.
`celld` reaches the gateway on node ports 30450 (stream) and 30451 (bind) of `dev-cp`, and trusts it through ConfigMap `spire-trust-bundle`.
ConfigMap `mgmt-op-key` in `cell-identity-system` holds the signing key of `mgmtd`, and `celld` applies only operations that this key signed.
`celld` reads both ConfigMaps only at start, so each one has a checksum annotation on the pod template, and a new key restarts the pod.

`cell:up` of a cell runs `scripts/attest-wait.sh` for `cell-identity`.
The script waits for four stages in turn:

| Stage | Meaning | Limit |
| --- | --- | --- |
| `bound` | `mise run mgmt -- status` shows the cell as bound, with the key IDs that the cell publishes now | 120 s |
| `applied` | `cell-records` holds the revision of the record of the cell | 60 s |
| `reloaded` | The server log shows the record of the cell at that revision or a later one | 150 s |
| `ready` | The rollout of `celld` finishes | 300 s |

The `reloaded` stage reads the server log since the last record change. A log that has rotated away makes it fail.
A stage that fails prints its name, the reason and the next command.
When the `bound` stage fails, the script prints two causes.
The first is the last bind refusal of the gateway for the cell, from `mise run gw -- status`.
The second is the last refusal of `mgmtd` for the cell.
After a new `source_mismatch` or `cell_unknown` from the gateway, it prints `CELL=dev-cp mise run cell:up` first.
The gateway admits a cell only by its node address.
When `mise run mgmt -- status` does not answer, the script prints `CELL=management LINK_ONLY=mgmt-api mise run cell:link` and does not wait.
When `mgmtd` has no `peer-root` for `dev-cp`, or `envd` logs a TLS refusal, the `applied` failure names the same command first.
At the start of `ready`, the script deletes a `celld` pod once when its `spire-agent` container is in `CrashLoopBackOff`.

`cell:verify` of `dev-cp` checks the key pins, the revision in `cell-records`, the node address of `management` and the envd objects.
`cell:verify` of a cell reads its record in `cell-records`.
A record with other keys than the cell publishes prints `mise run mgmt -- keycheck --cell <cell>`.

## Cell gateway

The cell gateway runs in `dev-cp`, in namespace `gateway-system`, as the harness component `cell-gateway`.
It is the StatefulSet `cell-gateway` with one replica and a SPIRE agent sidecar that attests with `k8s_psat`.
Its SVID is `spiffe://dev.env.poc.internal/cp/gateway`.
The stream listener is on node port 30450, and the bind listener is on node port 30451.
Both admit only the node addresses of the cells.
`envd` reaches the API of the gateway through Service `cell-gateway` on port 8452.
The gateway keeps its queue and its outbox in SQLite on a volume of 256 MiB.

The `cell:up` of `dev-cp` renders the gateway again.
Run it after a rebuilt cell.
After a restart of the VM, rebuild the harness, as the section on restarts says.

Use `mise run gw -- status` to read the state of the gateway.
The command prints one JSON line.
Other commands are `queue --cell <cell>`, `outbox`, `enqueue --cell <cell>` and `inject`.
The last two read standard input.

When the store of the gateway is lost, corrupt or full, run `mise run gw:reset`.
It sets the replicas to 0, waits until the pod is gone, deletes the volume claim `store-cell-gateway-0` and sets the replicas to 1.
When `envd` has a ready replica, it also waits for the first sync of `envd`.
It fails with one JSON error line when the volume claim does not exist.
It prints one JSON line with the old and the new epoch.
Use it only for this case, because the queue starts empty.

### Signed operations in a cell

`celld` keeps one open stream to the gateway, claims each signed operation on it, applies the operation and reports the result.
The only kind in production is `demo.append`.
It adds the line `<operation id> <text>` to ConfigMap `cell-ops-system/demo-log`.
`celld` keeps one ConfigMap `op-<id>` for each operation in the same namespace, with the state `claimed`, `applied` or `reported`.
Namespace `cell-ops-system` holds no pod.
Role `celld-ops` allows `celld` to create, get, list, update and delete ConfigMaps there, and nothing else.
`celld` and `celld` alone write `op-<id>` and `demo-log`, and both carry the label `poc.internal/made-by=celld`.
`cell:verify` and the harness prune leave them alone.

To follow one operation, run these commands:

```sh
mise run mgmt -- op create --cell dev-cell-1 --line "hello"
mise run mgmt -- op get <id>
mise x -- kubectl --context kind-dev-cell-1 -n cell-ops-system get configmap op-<id> -o jsonpath='{.data.record\.json}'
mise run gw -- status
```

To see where an operation stands, run `mise run ops -- trace <id>`.
It prints the operation at `mgmtd`, without its envelopes, and each row of the gateway queue that has the ID.
For an ID that `mgmtd` does not hold, it reads the queue of each cell.
To end an open or expired operation, run `mise run ops -- close <id>`.
`mgmtd` then signs a refusal and the operation is final.

The record becomes `reported` only after `mgmtd` holds the final result `applied`.
`mise run gw -- status` shows the number of open streams of each cell under `streams`.
The gateway allows two streams for each cell, one for each `celld` pod, and refuses a third with `replica_cap`.

Suppose `cell:verify` of a cell reports that `mgmt-op-key` differs from the key of `mgmtd`.
Then run `CELL=<cell> mise run cell:up`.
Suppose `cell:verify` of `dev-cp` reports that a cell has no stream.
Then run `CELL=<cell> mise run cell:up`, and read the log of the `celld` pod.
After a reset of `mgmtd`, run `cell:up` for each cell before the full link.
Each cell holds the old key until then.

`mise run gate:m5:soak` sends one operation to `dev-cell-1` each minute for 30 minutes.
It checks that each operation is applied once, also after the last minute.
It samples the gap between the enqueue and the first record in the cell once for each operation, 30 samples in all.
The gate fails when a sample reaches 15 seconds.
It prints the number of stream failures and of restarts for a new SVID.
Run it alone, after `mise run gate:m5`.

`mise run gate:m5:drill` loses the gateway volume while an operation is in flight.
It stops `celld`, signs an operation, stops `mgmtd` and lets `celld` apply the operation.
It waits until the outbox holds an item of kind `result` with the ID of that operation.
The status items of both cells also fill the outbox, so only that item shows the lost result.
Then it runs `mise run gw:reset` and starts `mgmtd` again.
Afterwards the epoch is higher, the operation is final with `applied` or `already_applied`, and the demo log holds one line for it.
At the end, `mise run harness:status` exits 0.
The drill runs `gw:reset` on purpose.
Run it alone, after `mise run gate:m5`.

After `gate:m5`, `gate:m5:soak` and `gate:m5:drill`, a scan reads the logs of `cellgw`, `envd`, `mgmtd`, `celld` and each `cell-proxy` since the start of the run.
A line with the shape of a signed token (two base64 parts that start with `eyJ`, each followed by a dot) fails the gate.
The scan prints the cluster, pod, container and line number, and never the line.
It cannot read the logs of a pod that a test deleted, or the log of a middle instance of a container that restarted twice.

After each apply, the harness deletes the objects of a component that its render no longer holds.
This covers Deployments, StatefulSets, DaemonSets, Services, ConfigMaps, ServiceAccounts, Roles, RoleBindings, NetworkPolicies, ClusterRoles, ClusterRoleBindings, ValidatingAdmissionPolicies and ValidatingAdmissionPolicyBindings.
The prune stops, and deletes nothing, when it cannot read the render or the render holds no object.
An object with the label `poc.internal/made-by` stays, because a process wrote it at run time.

### Read a refused operation or result

`celld` applies an operation only when the signature, the environment, the cell and the time are right.
It logs each refusal as `operation result` with `outcome`, `reason` and the operation ID.
The reasons are `signature_invalid`, `payload_invalid`, `wrong_target`, `env_mismatch` and `kind_unknown`.
The outcome `expired` means that the operation was late.
`celld` makes no `op-<id>` record and no `demo-log` line for a refused or expired operation.

When the envelope does not verify, `celld` cannot trust the ID in it.
The log line then holds the ID in `peeked_id` and leaves `op_id` empty.
`celld` reports such a refusal with an empty operation ID, and `mgmtd` counts it as `forgedSeen` for the cell.
`mgmtd` also counts a result with a wrong cell or a wrong envelope digest.
Such a result never closes the operation.
Run `mise run mgmt -- status` to read `forgedSeen` and `lastRefusal` of each cell.
`mgmtd` logs one `forged_seen` line for each cell in 5 minutes, so read the counter and not the log.
After a result with an empty operation ID, the gateway holds the queue row for 5 minutes.
The row ends at its 6th claim, about 25 minutes after the first.
To end a held row at once, wait for the operation to expire, then queue its genuine envelope again.
Run `mise run gw -- enqueue --cell <cell> --replay` with the envelope from `op get` on standard input.

`mgmtd` refuses a result item when its proof does not match the exact body of the item.
`lastRefusal` shows `proof_missing`, or `proof_invalid` with the detail `wrong_audience` or `subject_mismatch`.
A token of a key that the record of the cell does not hold gets the answer `retry` with the detail `unknown_kid`.
`mgmtd` then queues one key check for the cell in 60 seconds, and the counter `mgmtd.report.retry_unknown_kid` rises.
A refused report item has no request ID.
The log line `report_refused` holds the kind, the reason and the detail, and `mgmtd` writes one for each such set in 5 minutes.
The field `lastRefusal` of the cell holds the same set with the time.

An operation that no cell applies stays open until it expires.
When `mise run mgmt -- op get <id>` shows the state `expired`, run `mise run mgmt -- op close <id>`.
The command refuses during the 60 seconds of grace after the expiry.

The bind listener of the gateway checks the source address first.
A request whose source is not the node of the named cell gets `source_mismatch` and the status 403.
The gateway log shows `bind_denied` with the request ID that the probe prints.

### An operation does not finish

Run `mise run ops -- trace <id>` first.
It prints the operation at `mgmtd` and each row of the gateway queue that has the ID.
Read the cases in this order:

| What you see | What it means | What to do |
| --- | --- | --- |
| State `open`, no queue row | `envd` has not synced the operation to the gateway | Read `syncedAt` in `mise run gw -- status`, then the log of `envd` |
| Row `queued` with no holder and no claims | The cell has no stream | Run `CELL=<cell> mise run cell:up` and read the log of `celld` |
| Row `leased`, `claims` above 3 | The cell claims the operation again and again | Read the log of `celld` for the reason, then `mise run ops -- close <id>` after the expiry |
| Row `done`, state still `open` | The result is in the outbox or refused by `mgmtd` | Run `mise run gw -- outbox`, then read `lastRefusal` in `mise run mgmt -- status` |
| State `expired` with no final result | No cell applied it in time | Run `mise run ops -- close <id>` |
| An ID with no operation but a queue row | A forged or a replayed envelope | Read `forgedSeen` and `lastRefusal`, and see the section on refused operations |

The outbox of the gateway holds at most 10,000 items and 64 MiB, and each cell at most 2,000 items and 16 MiB.
The gateway counts an item that it cannot keep in `dropped`, and `harness:status` fails for 15 minutes after the last drop.
`celld` keeps each result until `mgmtd` reports it, and sends it again after a new stream, so a dropped result reaches `mgmtd` later.
A lost or full store of the gateway needs `mise run gw:reset`, as the section on the cell gateway says.

## Signed bundle sets

A bundle set holds every component of one cluster and the root bundle that lists them.
The management plane signs a set as an in-toto attestation in a DSSE envelope, with the Ed25519 key of `mgmtd`.
An operation of the kind `bundle.apply` carries the attestation.
In a cell, `celld` applies it. In `dev-cp`, `envd` applies it, and `mgmtd` hands it to `envd` in the ops pull, not through the gateway.
`management` has no signed sets. It keeps `mise run cell:publish`.
A cluster with a signed state takes bundles only from signed sets.

The applier works in these steps:

1. It checks the signature, the environment, the target, the expiry and the version.
   A cell also checks the floor and one approval, as [Approvals in the cell](#approvals-in-the-cell) describes.
2. It fetches each bundle from `registry-mirror` by digest, and checks every object against one policy.
3. It pushes the bundles to the bundle store, and moves the tag `current` of the root.
4. It waits for up to 5 minutes until each Application is Synced and Healthy at its digest.
   Each Application also needs a sync operation that succeeded at its digest after the tag moved.
   An Application whose digest did not change keeps the sync that applied it before.
   An Application that keeps its digest of the last good set also counts when it runs no sync and is Synced and Healthy at it.
   This includes `root` for a set with the components of the last good set.
   Argo CD starts no sync when the content compares equal, for example after a repair or a change of the repository URL.
   A component that is `Degraded` for 60 seconds after such a sync ends the wait early.
   `root` never ends the wait early, because its health is the health of its children.
5. When the set does not turn healthy, it moves `current` to the last good root.
   It terminates each sync of the failed set that still runs, in `root` and in the component Applications.
   It asks for a hard refresh of `root`, and waits for up to 5 minutes again.
   The good root was applied before, so an Application counts as restored when it is Synced and Healthy at that root and runs no sync.
   It then reports `rolled_back`.

A rollback creates no version and deletes no resource.
It does delete each Application that only the failed set added, and it leaves the resources of that Application in the cluster.
The next set gets a version above the failed one.

### Bundle commands

| Task | What it does |
| --- | --- |
| `mise run bundle -- publish --target dev-cp --target dev-cell-1 --wait` | Signs the hydrated set of each target, pushes it to `registry-mirror`, and starts the operation. With `--wait` it polls every 10 seconds for up to 15 minutes, and exits 1 unless the result is `applied` or `already_applied` |
| `mise run bundle -- get --target dev-cell-1` | Prints the last signed set of the target with the result of its operation |
| `mise run mgmt -- bundle get --target dev-cell-1` | Asks `mgmtd` for the same answer |
| `mise run bundle -- verify --target dev-cell-1` | Checks on the Mac that `mgmtd` signed the root of the state. The next section describes it |
| `mise run bundle -- cosign --target dev-cell-1` | Attaches the Sigstore bundle that `mgmtd` holds now to the last root on `registry-mirror` |
| `mise run bundle -- repair --target dev-cell-1` | Break glass for a bad `argocd` or `cell-system` set. A later section describes it |

A target is a cell name or `dev-cp`.
`mise run bundle` refuses `management`, and prints the command for it, `CELL=management mise run cell:publish`.
`mise run harness:up` ends with `bundle -- publish` for `dev-cp` and then for each live cell.
`publish` and `repair` take the cluster lock of each target, as `cell:up` does.
`mise run mgmt -- bundle sign --target <target> [--no-serve] [--ttl <duration>]` signs a set from a component list on standard input.
The tests use it. An operator uses `bundle -- publish`.
`bundle -- publish` refuses a set with more than 64 MiB of layers.
`bundle -- publish` also refuses a stale build, before it takes a lock or signs anything.
A hydrated bundle is stale when an input of its render is newer than `build/<target>/bundles/<component>/manifests.yaml`.
The inputs are the files of `components/<component>` and `components/lib`, `vendor/`, `scripts/lib.sh`, `scripts/hydrate.sh`, `scripts/ko-image.sh`, `cells/common.env`, `cells/<target>.env`, `internal/bundle/allow.json`, `build/<target>/facts.env` and `build/images.env`.
The error names the file and says to run `CELL=<target> mise run cell:hydrate`.
A live fact that a render reads from a cluster is not a file, so a change in it also needs `cell:hydrate`.

### After a change

| Change | Then run | Because |
| --- | --- | --- |
| A render input of a cell or `dev-cp` bundle changes | `CELL=<cluster> mise run cell:up` | A cluster with a signed state takes bundles only from signed sets, and `cell:up` publishes one |
| A target shows `rolled_back`, or has no signed root | Run `mise run mgmt -- bundle get --target <target>`. Fix the cause. Run `mise run bundle -- publish --target <target> --wait` | The next set gets a version above the failed one |
| A target shows `rolled_back` with the detail `rollback_unhealthy` | Run `mise run bundle -- repair --target <target>` before the next set, because a sync that still retries holds its Application. Then follow the row above | A bad `argocd` or `cell-system` set stops the path that a rollback needs |
| `internal/bundle/allow.json` or `internal/bundleapply/policy/bundle.rego` changes | Run `mise run images` with no image names. Roll each component whose digest changed: `CELL=management LINK_ONLY=mgmt-api mise run cell:link` for `mgmtd`, `CELL=<cell> HARNESS_ONLY=cell-identity mise run cell:up` for `celld` in each cell, and `CELL=dev-cp HARNESS_ONLY=envd mise run cell:up` for `envd`. Then run `CELL=<cluster> mise run cell:up` for each cluster | `mgmtd`, `celld` and `envd` embed both files, and the `argocd` bundle repeats the list in the AppProjects. Images come first, then the set. An old `mgmtd` refuses a set with a new component as `payload_invalid` with the detail `set`. An old applier refuses it as `component_unknown`. A change of the list moved six image digests in the live runs. When the SPIRE server pod of `dev-cp` has run for a long time, the narrow run for `celld` fails at the attest wait. Run a full `CELL=<cell> mise run cell:up` then |
| A person creates or deletes a cell | Follow the rows of [Provisioning](#provisioning). The admit stage and `cell:down` publish a signed `dev-cp` set and render `envd` again | The SPIRE cell subjects live in the signed `spire-server` bundle, and the cell rules live in the `envd` harness component |
| A new image of `mgmtd`, the cell gateway or `envd` rolls, and `envd` holds a local revocation entry | Roll `mgmtd` first with `CELL=management LINK_ONLY=mgmt-api mise run cell:link`. Then run `CELL=dev-cp HARNESS_ONLY=cell-gateway mise run cell:up`. Run `CELL=dev-cp HARNESS_ONLY=envd mise run cell:up` last | `mgmtd` and the cell gateway decode the posts of `envd` strictly. The render order rolls `envd` first, so it cannot do this |
| `CELL=<cell> HARNESS_ONLY=cell-identity mise run cell:up` fails at the attest wait | Run a full `CELL=<cell> mise run cell:up` | The narrow run waits for a log line of the SPIRE server. A pod of the SPIRE server in `dev-cp` that has run for a long time no longer holds it |
| The operator key pins change | Run `mise run operator:check-key`. Then run the `cell:up` command of `dev-cp` that it prints, with `OPERATOR_KEY_ACCEPT_CHANGE=1`. Then run `OPERATOR_KEY_ACCEPT_CHANGE=1 CELL=management LINK_ONLY=mgmt-api mise run cell:link`, which renders the pin of `mgmtd` | The pin helper refuses a changed pin without that flag. The pins sit in `envd`, the cell gateway, the SPIRE server of `dev-cp` and `mgmtd`. `operator:rotate-key` runs these steps itself |
| You rotate the store tokens | `CELL=<cluster> STORE_TOKENS=1 mise run cell:restart` | New pods get new projected tokens |
| `vm:up` runs, or the mirror has a new address | `CELL=<cell> HARNESS_ONLY=cell-identity mise run cell:up` for each cell, then `CELL=dev-cp HARNESS_ONLY=envd mise run cell:up` | The rules N45 and N48 admit the mirror by address. When the SPIRE server pod in `dev-cp` has run for a long time, run a full `cell:up` for the cell instead |
| A subject joins `SPIRE_CELL_SUBJECTS` or `SPIRE_LOCAL_WORKLOADS` | `HARNESS_ONLY=admission CELL=<cluster> mise run cell:up` in each cluster that it names | The render of `admission` reads the lists |
| A node port, a host field or a writer changes | Edit `internal/admission/rules.json`. Run the same command in each cluster of the role | The policies pin exact objects |
| A platform bundle adds a cluster-scoped RBAC or webhook object | Edit `config/pkl/policy/base.json` and run `mise run config:policy`. Then follow the row for `allow.json` above | The engine and the AppProjects read the allow-list |
| A cluster joins the topology | `mise run kms:create-kek -- --cluster <name>` with `kmsd` up, before its create, and the set `admission` in its topology entry | The host service refuses a create with no KEK |
| A node container restarts | `mise run harness:readdress -- --check`. When it reports a move, run `mise run harness:readdress` | The NetworkPolicies of N51 and N52, and the collector egress to the API server, hold node /32 addresses. N50 holds the Docker DNS ports of the node, which change at each start of the node container |
| The `management` node moves or is created again | `mise run kms:serve -- restart` | The port-forward N54 of `kmsd` targets the collector Service of `management`, and a restart opens it again |
| The Mac restarts | `mise run kms:serve -- start`, then `mise run hostsvc:serve -- start` | `kmsd` holds the KEKs in memory only |
| `SPIRE_SERVER_REPLICAS` changes | For a higher count, the owner runs `CELL=dev-cp mise run pki:rotate-intermediate -- --all`, then `CELL=dev-cp mise run cell:up`, then the rotation again. [Move a live harness to two servers](#move-a-live-harness-to-two-servers) shows the order. For a lower count, run `CELL=dev-cp mise run cell:up` | Each ordinal needs its own intermediate pair, and the render reads the pairs |
| The SPIRE datastore is new or lost | Nothing by hand | The datastore holds the attested agents and the entries. spire-controller-manager writes the entries again, and each agent attests again as a new agent |
| A limit of the `cluster_jwt` plugin or the attest gate changes in the render | `CELL=dev-cp mise run cell:up` | The plugin reads its config at start, and the gate reads its flags at start |

After the bootstrap apply, `cell:up` moves a store from M7 to M8.
It applies the rendered store network policy and StatefulSet with the field manager of Argo CD, so that the old probe and port go.
It also deletes a store pod of an older revision that never became Ready.
The step changes nothing in a new cluster or in a cluster that already has the M8 store.

### Check a set with cosign

`mise run bundle -- verify --target <target>` runs `cosign verify-attestation` on the Mac, offline, with the public key that `mgmtd` serves now.
It prints one JSON line with the signed version and the subjects of the statement: the root and each component.
It changes nothing.
The demo uses no transparency log and no certificate.
It shows that the attestation verifies with the management key, and nothing more.
`mgmtd` also prints the attestation as a Sigstore bundle of version v0.3 with a key hint, and `bundle -- publish` attaches it to the root on `registry-mirror`.
`cell:verify` checks that `mgmtd` signed the root of the state. `harness:status` compares the live `root` Application with that root.

### Key rotation and the option `--no-serve`

`mise run mgmt -- rotate-signing-key` signs each open served `bundle.apply` operation again with the new key.
A set that you sign with `--no-serve` stays as it was. A new signature over an old version would be input that an applier accepts after its mark reset.
The `mgmtd` state keeps such a set apart from the last served one.
`bundle -- get` and `mgmt -- status` show the last served set. When `mgmtd` holds no served set, they show the last set that no applier received.

The Sigstore bundle on `registry-mirror` still carries the old key, and the referrer of the old key stays.
After a rotation, run `mise run bundle -- cosign --target <target>` for each target.
Run it before any repair, because the repair verifies the root against the current key.
`bundle -- verify` and the repair pick the referrer whose key hint matches the current key.
`cosign` prints one statement for each signed version of a root.
`bundle -- verify` takes the statement whose version equals the version of the good root in the state, and fails when none matches.
The repair takes the statement of the version that `good[0]` records. When none matches, it takes the highest version.

The version mark of a target resets when the key that set it is no longer trusted.
The applier logs `bundle_version_reset`.
The next set carries the new epoch.
`celld` reads the operation keys at start for the executor, and the engine reads the key directory again for each apply.
After a key leaves the directory, run `CELL=<cell> mise run cell:restart`, so that both trust the same keys.
An operation that the old key signed ends with `signature_invalid`.
When the engine cannot read the keys, the operation stays open and the effect retries.

### Runbook: bundle sets

Read the result first: `mise run mgmt -- bundle get --target <target>` and `mise run ops -- trace <id>`.
The result holds an outcome, a reason and a detail.
The applier also logs `bundle refused` with the component, the reason, the detail and the object.
Read it with `mise run harness:logs <cell> app.kubernetes.io/name=celld`, or with the selector `app.kubernetes.io/name=envd` in `dev-cp`.

| Reason or outcome, then detail | What it means | What to do |
| --- | --- | --- |
| `version_old` | The set is below the version mark, or at the mark after a rollback | Run `mise run bundle -- publish --target <target> --wait`. `mgmtd` gives the next version |
| `version_old`, `version_conflict` | A set repeats the version of the mark with other content | Do the same as for the row above |
| `wrong_target` | The operation is for another cell, or an operation for `dev-cp` reached a cell | Check `--target`. A set for `dev-cp` goes only to `envd` |
| `wrong_target`, `target` | The attestation names another target than the operation | Sign the set again with the right `--target` |
| `payload_invalid`, `statement` or `subjects` | The envelope or the statement is wrong | Sign the set again. Do not edit the envelope |
| `payload_invalid`, `version_given`, `set`, `too_large`, `target` or `ttl` | `mgmtd` refused to sign. A caller gave a version. Or the component list has the wrong shape or an unknown name, the set is too large, the target is unknown, or the lifetime is wrong | Fix the input of `publish` |
| `signature_invalid` or `env_mismatch` | The key is not trusted, or the set is for another environment | Read the key rotation section above. Run `mise run mgmt -- keys --cell <cell>` |
| `digest_mismatch`, a component or `root` | The mirror holds other bytes than the signed digest | Run `CELL=<cluster> mise run cell:up`, which hydrates and publishes again. Check the mirror for a push of another pod |
| `component_not_allowed`, `component_unknown` | A hand-built set names a component outside the role of the target. `publish` refuses an unknown name earlier, at `mgmtd`, as `payload_invalid` with the detail `set` | Fix the name. A cell takes the platform components and `apps-sample`. `dev-cp` takes the platform components and the three of its own |
| `component_not_allowed`, `kind`, `namespace`, `namespace_missing`, `cluster_kind_namespaced`, `kind_unknown_scope` or `items_list` | An object has a kind or a namespace that the class of the component does not allow, or the engine cannot place it | Remove the object, or move it to a component of the right class. An application bundle places objects in `apps-sample` only |
| `component_not_allowed`, `harness_namespace`, `harness_label` or `harness_object` | A bundle names a harness namespace, carries the harness label, or names a guard policy | Remove the object. The harness owns these |
| `component_not_allowed`, `service_type` or `mesh_opt_out` | An application bundle has a Service that is not `ClusterIP`. Or it has a pod that refuses the sidecar, or a label or annotation that changes or bypasses it. The only Istio key it may set is `sidecar.istio.io/inject`. The refused keys are the others under `sidecar.istio.io/`, `inject.istio.io/` and `traffic.sidecar.istio.io/`, and `istio.io/rev` and `proxy.istio.io/config` | Remove the Service type or the key |
| `component_not_allowed`, `reserved_object` | An application bundle holds ConfigMap `kube-root-ca.crt`, ConfigMap `istio-ca-root-cert` or ServiceAccount `default`. The cluster creates these objects in every namespace, and no Application tracks them | Remove the object |
| `component_not_allowed`, `service_account_token` | A bundle of any class holds a Secret of type `kubernetes.io/service-account-token`. The guard `bundles-app-limits` also refuses it in a cell | Remove the Secret |
| `component_not_allowed`, `foreign_service_account` | A pod of an application bundle names a ServiceAccount that the same bundle does not declare, other than `default` | Declare the ServiceAccount in the bundle, or remove the name |
| `component_not_allowed`, `appproject_spec`, `not_canonical`, `layout`, `list`, `too_large` or `policy_error` | An AppProject differs from the locked one. Or the bytes have no canonical form, the layout or the list is wrong, the set exceeds a limit, or the policy failed | Read the `bundle refused` log line for the object |
| `policy_blocks_planes`, `<namespace>/<name>` | The bundle names a harness plane policy | Remove the object. The plane policies belong to the harness |
| `policy_blocks_planes`, `mesh_injection` | A Namespace or a pod template in a guarded namespace sets mesh injection | Remove the label |
| Outcome `rolled_back`, reason `unhealthy`, detail `<app>:<sync>/<health>` | An Application did not turn healthy. The applier restored the last good root | Fix the cause. Publish again |
| Outcome `rolled_back`, reason `unhealthy`, detail `timeout:<app>:<sync>/<health>` | The set did not turn healthy in 5 minutes. With `Synced/Healthy`, Argo CD ran no successful sync of the set for that Application | See the next section. The log line `bundle health wait timed out` names the last operation of the Application |
| Outcome `rolled_back`, reason `unhealthy`, detail `rollback_unhealthy` | The rollback also failed, because the set broke the path that reads the store | Run `mise run bundle -- repair --target <target>`. Then publish |
| `bundle_open` | `mgmtd` already has a served set for the target with no final result | Wait for the result, or for the expiry. Then run `mise run ops -- close <id>` |
| `not_bound` | The cell is not bound | Run `CELL=<cell> mise run cell:up` |
| `query_invalid`, `bundle_key_retired` or `bundle_unknown` | An admin request has a bad query, names a key that left trust, or names an unknown set | Read the query, then `mise run mgmt -- keys --cell <cell>` |
| `peer_not_allowed` in the log of `store-proxy`, `no_token`, `token_invalid`, `audience` or `subject` | A caller has no token, a bad token, a token for another audience, or the wrong service account | See the section on the store |
| `request_not_allowed`, `method` or `path` | The proxy refused a method or a path | A caller outside the applier and the repo server asked the store |

Four more cases:

- `timeout` is the usual end of a bad Deployment.
  Argo CD marks a Deployment `Degraded` only after `progressDeadlineSeconds`, so the wait runs to its end.
  Argo CD fails a sync at once when a resource of an earlier wave turns `Degraded`.
  It does not wait for `controller.sync.timeout.seconds`. It retries the same revision with a backoff of 10 seconds that doubles, five times, which holds the Application for about 6 minutes.
  The rollback terminates these syncs, so the good root does not wait for the retries.
  The forward path terminates nothing, so run the repair before the next set after `rollback_unhealthy`.
  Argo CD does not sync a digest again when its last sync of that digest failed.
  A set that sends that digest again times out and rolls back, unless someone syncs the Application by hand or the set changes its content.
  A set whose workloads need more than 5 minutes ends in a rollback.
  A bad `dev-cp` set can stop attestation and the relay for up to 5 minutes before the rollback.
- A recreated cell fails the telemetry check for up to 5 minutes after it turns valid.
  `harness:status` shows `telemetry` with `wait: true` in that time. Wait up to 5 minutes. Do not repair.
- An operation that is in flight at its expiry gets its result when the engine finishes.
  A new operation for the same set resumes it.
- A pod that dies in the middle of an apply keeps the lock for about 12 minutes.
  The new pod retries with the same operation ID, and resumes the apply after the lock ends.
  `harness:status` fails when a state stays `applying` for more than 10 minutes after its `until` time.

`bundle_open` means that a served set waits.
The set lives 30 minutes by default.
Wait for the expiry. Then run `mise run ops -- close <id>`.
`gate:m8:repair` reports an open set and waits for it for up to 35 minutes, then stops with the command to run again.
A set that you sign with `--no-serve` never counts, because no applier receives it.

A repeated operation ID returns the stored result.
When a later refusal overwrote that result, the answer comes from the state, and for a rolled back set it says `rolled_back` with no detail.
`celld` also answers an older operation of the same set with `already_applied`.
A forward resume under a new operation ID leaves the old operation with no record.

### Repair a bad argocd or cell-system set

A set that breaks the repo server, the token client or the store proxy can end `rolled_back` with `rollback_unhealthy`.
Nothing then reads the restored tag, so the rollback cannot finish.
`harness:status` names `mise run bundle -- repair --target <target>`.

The repair verifies the signature of the root and runs the bundle policy on the bundles that it applies:

- The root of `good[0]` is the bootstrap root that `build/<target>/root.json` names, or a root that `cosign` verifies offline against the current key of `mgmtd`.
- The digests of `argocd` and `cell-system` come from the root layer, and the signed statement names the same digests.

A signature proves that `mgmtd` signed the set, and not that the set was good.
So the repair runs the bundle policy on the two bundles before it applies them, and refuses on any deny.

Then the repair restores the verified root under `current` through a port-forward to the loopback registry of the store pod.
It pins the Applications `cell-system` and `argocd` at the good digests.
It applies the two bundles of `good[0]` with the administrator kubeconfig, and deletes the pod `bundle-store-0`.
It refreshes the root and waits until every Application of the good root is Synced and Healthy.
It prints one JSON line.
The repair restores signed content, but no signature covers the act.

The repair refuses a verified root whose signed version is lower than the version that the state records for `good[0]`.
Add `--allow-older` for a deliberate rollback to older signed content: `mise run bundle -- repair --target <target> --allow-older`.
The state ConfigMap `bundle-state` carries no signature.
Its RBAC is the control, as the residual limits say.

After a repair, run `mise run bundle -- publish --target <target> --wait`.
`mise run gate:m8:repair` runs the repair first for a target in `rolled_back` with `rollback_unhealthy`, then publishes again.

### Break glass and the store

`CELL=<cluster> BUNDLE_PUBLISH_UNSIGNED=1 mise run cell:publish` publishes an unsigned root over the signed state of `<cluster>`.
Name the cluster in the command, because `CELL` defaults to `dev-cell-1`.
`cell:publish` refuses the break glass when `CELL` is not set in the environment.
The check of the signed root in `cell:verify` then fails until a signed publish: `mise run bundle -- publish --target <target> --wait`.

`CELL=<cluster> STORE_TOKENS=1 mise run cell:restart` rotates the projected tokens of the store.
It restarts the applier, `bundle-store-0` and `argocd-repo-server`.

The pod `bundle-store-0` has two containers.
The registry listens on `127.0.0.1:5001`.
The container `store-proxy` listens on port 5000 and checks each token with the TokenReview API of the cluster.
A read admits only the repo server of `argocd`. A write admits only the applier of the cluster.
The container `store-token` in `argocd-repo-server` adds the token for Argo CD.
It sends the token over plain HTTP inside the cluster.
The token has the audience `bundle-store` and lives 10 minutes.
`store-proxy` logs only the requests that it denies, with the reason, the detail, the method, the subject and a request ID.
It answers a denied request with HTTP 403 and no challenge, so a plain Docker or Argo CD client cannot talk to it.
It keeps an accepted token for up to 30 seconds and never past its expiry, and a refused token for 10 seconds.
A token of a deleted service account can therefore still read for up to 30 seconds.
It runs at most 8 token reviews at once, and answers 503 with `overloaded` beyond that.
The bootstrap publish and the repair bypass the proxy through the loopback port-forward.

### What harness:status and cell:verify report

`mise run harness:status` exits 1, with the next command, in these bundle cases:

| Case | Command |
| --- | --- |
| A live cell or `dev-cp` has no signed bundle state | `mise run bundle -- publish --target <target> --wait` |
| The state is `rolled_back` | `mise run bundle -- publish --target <target> --wait`. The problem names the detail |
| The state is `rolled_back` with `rollback_unhealthy` | `mise run bundle -- repair --target <target>` |
| The state is `applying` or `rolling_back`, and its `until` time is more than 10 minutes in the past | `mise run bundle -- publish --target <target> --wait` |
| The Application `root` is at another digest than the root of a healthy state | `mise run bundle -- publish --target <target> --wait` |
| An AppProject has no allow-list annotation, or one that differs from the digest that the applier reports | `mise run bundle -- publish --target <target> --wait` |
| `mgmtd` holds a served `dev-cp` set with no result for more than 5 minutes after its issue time, and `envd` does not apply it | `mise run bundle -- get --target dev-cp` |

A state that waits gives no problem: `applying` or `rolling_back` with an `until` time in the future, or less than 10 minutes in the past.
`harness:status` takes the ages from the clock of a node.
An allow-list mismatch can also mean that the running images of `celld` or `envd` are older than the checkout, because a build does not deploy.
Run `mise run images`, roll `celld` and `envd` as the row for `allow.json` says, and publish again.

`cell:verify` in a cell and in `dev-cp` makes these checks:

- `mgmtd` signed the root in the bundle state. `cosign` verifies it offline on the Mac, as `bundle -- verify` does. A bootstrap state fails this check, and the output says to run `mise run bundle -- publish --target <target> --wait`.
- The guards that keep Argo CD away from the harness equal their render. A cell has `bundles-spare-harness` and `bundles-app-limits`. `dev-cp` has `bundles-spare-harness`.
- The store proxy admits the one writer of the role and the token client of the repo server, with the audience `bundle-store`.
- Each harness plane policy of the role exists with its label. The policies `plane-cells` in `spire-system` and `relay-system` are not required while no cell is live, because the `envd` render leaves them out.
- The allow-list digest that the applier reports equals the annotation of each AppProject.

In `management`, it makes only the check of the store proxy, which has no writer.

### Gate of M8

`mise run gate:m8` runs the end-to-end tests of M8. Build the images first with `mise run images`.
It first runs `gate:m6:repair`, `gate:m7:repair` and `gate:m8:repair` with `--check`, and the image check of M7.
The image check also covers `cell-proxy` in `bundle-store-0` and in `argocd-repo-server`.
Then it runs the tests that match `^TestM8`, with `-short`.
`GATE_M8_LONG=1 mise run gate:m8` drops `-short`.
`harness/versions.env` holds `GATE_M8_BUDGET_MINUTES` and `GATE_M8_TEST_TIMEOUT_MINUTES`.
The budget is 105 minutes, 1.5 times the slower of two clean runs, rounded up to 5 minutes. The go test timeout is twice the budget.
The gate stops at once when one of them is empty.
A run whose tests pass removes the record `build/gate/m8-bundles`. A failed run keeps it.
The token scan also reads the logs of `store-proxy` and `store-token`, and the files `build/gate/m8-*`.

`mise run gate:m8:repair` repairs what a stopped run leaves, in this order:

1. It deletes the namespaces `m8-*` and the test Applications `m8-*` that carry the label of the e2e tests, and waits until they are gone.
2. For a target in `rolled_back` with `rollback_unhealthy`, it runs `mise run bundle -- repair --target <target>`.
3. It publishes the hydrated set again for each target that a test changed, with `dev-cp` first.
   A target counts when it is in `build/gate/m8-bundles`, holds the Application `apps-sample`, holds the ConfigMap `m8-marker` in `apps-sample` or `apps-demo`, is in `rolled_back`, or has an open set.
   Before each publish it waits for an open set to end, for up to 35 minutes, because `mgmtd` refuses a new set with `bundle_open`.
   After the publish it deletes the marker ConfigMap.

`mise run gate:m8:repair -- --check` only reports each trace with the command that repairs it, and exits 1.
It exits 0 when it finds none.

## Island mode and revocation

An island is a part of the PoC that lost its upstream link. M9 covers two levels.
In an environment island, `dev-cp` cannot reach `management`.
In a cell island, a cell cannot reach `dev-cp`.
A revocation makes the PoC refuse a cell. An operator revokes a cell through `mgmtd`, or on the Mac while `dev-cp` is an island.

### Island mode

Each level has its own expected behaviour.

- In an environment island, `dev-cp` and the cells stay connected to the SPIRE server of `dev-cp`. Every SVID renews, and no container restarts.
  `envd` and `celld` keep their queues. The outbox of the cell gateway grows, and it drains after the heal. In the run of 2026-11-22, the outbox grew to 18 items in 4 minutes and drained in 19 seconds.
- In a cell island, the cell cannot renew its agent SVIDs. About one SVID lifetime into the island, the agent sidecars of the cell restart in place.
  Their restart counts rise, and they attest again after the island. No pod is replaced, and customer traffic continues.
  In the run of 2026-11-22, the agents exited 5 to 39 seconds after their SVIDs expired.
  Each agent was Ready within 18 seconds of the heal.
- Workload API clients take a new SVID within about 11 seconds after their agent returns, by design. The retry caps give this bound. In two slow runs, the new SVID came about 5 seconds after the agent returned, or 7 to 10 seconds after the heal.
- The stream retry of `celld` stops at 5 seconds.
- `mgmtd` reads the cell keys from the host service on the Mac. It checks each bound cell every 15 minutes, whether or not `dev-cp` is connected.
- An operation expires 1 hour after its signature. Work that `mgmtd` queued before a longer island never applies, and a bundle set is an operation too.
- A cell island longer than an SVID lifetime makes every agent of the cell attest again. The attestation limits of the SPIRE server then slow its recovery.
- The island signals are `envd.upstream.age`, `celld.upstream.age` and `celld.svid.remaining`, and the fields `island`, `overlay`, `bans` and `svidTTL` of `harness:status`. No alert evaluator reads them.

`harness:status` reports collector export retries for 5 to 10 minutes after a cell restart or a heal. They clear by themselves.

### Cut and heal a link

`mise run partition` cuts and heals the traffic between two kind clusters with tagged firewall rules.
A cut covers the IPv4 and the IPv6 address of the peer, in the chains `FORWARD`, `INPUT` and `OUTPUT` of one node.
The cut stays until a heal.
`--hold`, from 1 to 600 minutes, sets the end of the hold in the output.
A timer in the node removes each rule 15 minutes after that end, even if the tool does not run again.

```sh
mise run partition -- cut --from dev-cell-2 --to dev-cp --direction both --hold 10   # a cell island
mise run partition -- cut --from dev-cp --to management --direction both --hold 10   # an environment island
mise run partition -- list
mise run partition -- heal --tag <tag>
mise run partition -- heal --all
```

Each `cut` prints one JSON line with the tag. A heal takes about 4 seconds, and the `celld` stream returns about 10 seconds later.
The mirror, `host.docker.internal` and the API ports stay reachable during a cut.

### Revoke a cell

While `dev-cp` is connected to `management`, ask `mgmtd` to revoke a cell. Then undo the revocation when you need to:

```sh
mise run mgmt -- revoke --cell dev-cell-2
mise run mgmt -- unrevoke --cell dev-cell-2
CELL=dev-cell-2 mise run cell:restart
```

A revoke of a cell that is already revoked prints `"already":true`.
A revoke while `dev-cp` is not connected waits in the queue and prints `"queued":true`.
`unrevoke` works only while `dev-cp` is connected, and only when `envd` holds no entry for the cell.
`mgmt -- restore --revision <n>` refuses a revision below the last revocation, with `restore_past_revocation`.

A revocation reaches these points:

| Point | Effect | Time |
| --- | --- | --- |
| Plugin of the SPIRE server | Refuses new attestations, with the reason `revoked` | Expected about 60 seconds after the revoke, from the ConfigMap sync and the reload every 10 seconds. In two slow runs, the record reached the pod 26 and 50 seconds after the revoke. The plugin refused by at most 32 and 57 seconds |
| Cell gateway | Refuses hello, claim and bind with `cell_revoked`, and closes the live streams | Within 1 second after the gateway receives the record |
| Container `agent-ban` | Bans the agents of the cell | Within 10 seconds after the pod holds the record, and about 4 seconds to take effect |
| `cell-proxy` servers of `management` | Close the connections of the cell | Within 5 seconds after the log line `registry reloaded`, which follows the revocation by up to 81 seconds |

A ban alone does not stop a cell. The restart of a banned agent attests as a new agent within 1 second.
The plugin and the gateway refuse the cell.

While `dev-cp` is an island, revoke on the Mac with the operator key.
The entry names the cell and the record revision that `envd` holds.
`envd` and the gateway hold the cell revoked, and `mgmtd` adopts the entry when the environment reconnects.

```sh
mise run revoke -- local --cell dev-cell-2
mise run revoke -- list
mise run revoke -- reapply
mise run revoke -- clean
```

- `local` signs an entry with the operator key and writes it to `envd-system/local-revocations`. It prints one JSON line with `id`, `cell` and `record`.
- `list` prints each entry with its state: `held`, `pending`, `stale`, `settled` or `invalid`.
- `reapply` writes the held and pending entries of `build/operator/revocations.log` back, after you lose `dev-cp`.
- `clean` deletes only stale and settled entries. A key that does not verify needs a manual delete, and `harness:status` prints the command.

### Operator key

The operator key is an Ed25519 key. Its seed stays in your secret manager and moves only through pipes.
Add these lines to `.envrc.local`, as `.envrc.local.example` shows:

```sh
export POC_SECRET_READ_CMD='<your secret CLI> read "$1"'
export POC_SECRET_WRITE_CMD='<your secret CLI> write "$1"'
export POC_OPERATOR_KEY='<remote key prefix for the operator key>'
```

Create the key once:

```sh
mise run operator:create-key
CELL=dev-cp mise run cell:up
CELL=management LINK_ONLY=mgmt-api mise run cell:link
mise run operator:check-key
```

After `harness:down` and `harness:up`, the new `management` cluster has no `operator-pub`, but `build/operator/key.env` and the key remain.
`harness:up` then stops at the operator key. Restore the pin with the existing key, run the commands that it prints, and then rerun the remaining `harness:up` steps that the failed run printed:

```sh
mise run operator:restore-key
CELL=dev-cp mise run cell:up
CELL=management LINK_ONLY=mgmt-api mise run cell:link
mise run operator:check-key
```

`operator:restore-key` refuses while `operator-pub` exists, and when `key.env` is absent. It writes nothing when the SHA-256 of the key differs from `key.env`.

`operator:check-key` prints `"match":true` when every pin matches. It compares the key in the secret manager with each public pin in the PoC.
It reads the pin ConfigMaps and `server.conf`. It does not read the keys that the running processes loaded.
A pin that differs shows in the output, because the Mac administrator can change a pin.

Rotate the key with an overlap of two keys, and then with the new key alone:

```sh
mise run operator:rotate-key
mise run operator:rotate-key -- --emergency
```

The option `--emergency` replaces the old key at once. Use it for a lost or leaked key, or to finish a rotation that stopped. It needs no old key.
The rotation refuses during a cut, while `dev-cp` is not connected, during a slow tier, and while `envd` holds an entry.
It checks this before it reads the secret manager, and its message names the cut or "not connected".
`mgmtd` reads the operator keys from `mgmt-system/operator-key` at start, after the link of `mgmt-api`.
While the secret manager is unreachable, an operator cannot revoke a cell locally.
Before each slow-tier run, the owner unlocks the secret CLI.

### Runbook: island mode and revocation

| Case | What to do |
| --- | --- |
| A refusal with `revoked`, with the field `source` set to `record` or `overlay` | The plugin refuses the cell. `record` means the signed record revokes it, and `overlay` means `envd` holds a local entry |
| A refusal with `cell_revoked` | The gateway or a `cell-proxy` server refuses the cell. Run `mise run mgmt -- status`. It shows whether `mgmtd` adopted the revocation |
| `revocation_invalid` in the `envd` log | The entry fails the check of its signature, its form or its environment. Run `mise run operator:check-key`. Then sign the entry again with `mise run revoke -- local --cell <cell>` |
| `revocation_stale` | The record of the cell is newer than the entry. Run `mise run revoke -- clean` |
| `revocation_unknown_cell` | The cell has no record. Run `mise run revoke -- list`. Check the cell name |
| `revocation_overflow` | `envd` holds the maximum of 16 entries. Run `mise run revoke -- clean` |
| `mgmtd` answers `not_bound` (404) | The cell is not bound to `mgmtd`. Check the name. Run `mise run mgmt -- records` |
| `mgmtd` answers `not_connected` (409) | Only `unrevoke` needs `dev-cp` connected. Heal the cut. Wait until `mise run mgmt -- status` shows `applied` equal to `signed`. Run `unrevoke` again |
| `mgmtd` answers `not_revoked` (409) | The cell is not revoked, so `unrevoke` has nothing to undo |
| `mgmtd` answers `overlay_held` (409) | `envd` holds an entry for the cell. Wait about 10 seconds for `envd` to settle it. Run `mise run revoke -- clean`. Then run `unrevoke` again |
| An adopted overlay entry stays in `revoke -- list` | The next signed revision settles it. Run `mise run revoke -- clean` to delete a stale or settled entry |
| You revoked a cell by mistake | Run `mise run mgmt -- unrevoke --cell <cell>`. Run `mise run revoke -- clean`. Then run `CELL=<cell> mise run cell:restart`, so that the agents attest again |
| `envd` holds an entry that `mgmtd` refuses | `harness:status` fails after 10 minutes while `dev-cp` is connected. Run `mise run operator:check-key`. Render the pin of `mgmtd` with `OPERATOR_KEY_ACCEPT_CHANGE=1 CELL=management LINK_ONLY=mgmt-api mise run cell:link`. Run `mise run mgmt -- revoke --cell <cell>`. Run `mise run mgmt -- unrevoke --cell <cell>`, so that a signed revision settles the entry. Run `mise run revoke -- clean`. Then run `CELL=<cell> mise run cell:restart` |
| A writer replayed an old signed entry, and the cell stays revoked | Run `mise run mgmt -- revoke --cell <cell>`. Run `mise run mgmt -- unrevoke --cell <cell>`. Run `mise run revoke -- clean`. Then run `CELL=<cell> mise run cell:restart`. The un-revoke rule of `mgmtd` refuses to adopt the old entry again |
| The gateway store is corrupt | The gateway holds no overlay until the next sync of `envd`. This takes about 10 seconds while `envd` runs |
| A cell lost its bundle store | The applier refills the store from its state and the mirror, once each minute. If it does not, run `mise run bundle -- publish --target <cell> --wait` |
| You lost `dev-cp` | After the rebuild, run `mise run revoke -- reapply` |

The overlay of the gateway and `envd` counts a hold of more than 10 minutes from `issuedAt`, because `envd` records no admit time.
`mgmtd` keeps a mirror of revocation events with no bound. Only an admin action or a signed entry adds an event.
The container `agent-ban` has no probe. A configuration error makes it exit before any ban, and it shows as restarts.
With no live cell, the server pod of `dev-cp` has no `agent-ban` or `attest-gate` container, and `cell:verify` and `harness:status` do not require them.
`cell:up` with `HARNESS_ONLY=cell-identity` waits for a log line of the SPIRE server. A pod of the SPIRE server in `dev-cp` that has run for a long time no longer holds it. In that case run a full `cell:up`.

### Gate of M9

`mise run gate:m9` runs the slow tier overnight. Build the images first with `mise run images`.
The tier uses SVIDs of 1 hour, so each island holds for three lifetimes. Two full runs took 4 hours 30 minutes and 4 hours 45 minutes.
The lifetime comes from `GATE_M9_SVID_TTL` in `harness/versions.env`. A different value in the environment wins, and the run is then not a record.
`GATE_M9_SVID_TTL=1m` makes the estimate about 1.5 hours.

The gate runs in phases:

1. Phase 0 runs the repair checks of M6 to M9 and the image checks. It keeps the Mac awake, and it refuses battery power unless `GATE_ALLOW_BATTERY=1`.
   It then switches the SVID lifetime of `dev-cp` and waits until every SVID has it.
2. Each M9 test runs in its own `go test` invocation, in this order: `TestM9LocalRevocationDuringIsland`, `TestM9ConnectedRevocation`, `TestM9OneWayPartitions`, `TestM9KeyRotatedDuringEnvironmentIsland`, `TestM9StoreLostDuringCellIsland` and `TestM9IslandsHold`.
   The run stops at the first failure.
3. Phase 7 scans the logs for a token, restores the lifetime and runs `harness:status`. It also runs after a failure.

`mise run gate:m9 -- -run '^<test>$'` runs one test with Phases 0 and 7 around it. That run is not a record.
`GATE_M9_BUDGET_MINUTES` bounds the whole tier, and `GATE_M9_TEST_TIMEOUT_MINUTES` is the timeout of each `go test` invocation.
A Go timeout skips every cleanup, so run `gate:m9:repair` after a timeout.

`mise run poc:gate -- fast` runs `gate:m1` to `gate:m8`, with `gate:m6:provision`, then `gate:m10`, `gate:m12`, `gate:m15` and `gate:m13`, and stops at the first failure.
`GATE_FAST_BUDGET_MINUTES` is 545. This is 1.5 times one clean run with `gate:m13`, 21774 s on 2026-12-13, rounded up to 5 minutes.
`mise run poc:gate -- slow` runs `gate:m9` and then `gate:m11` with `GATE_M11_MGMTKEY` and `GATE_M11_RESTORE` set to 1. The slow tier skips the root rotation test, because each run leaves one more retired root in `dev-cp`. `mise run poc:gate -- all` runs both tiers. `gate:m11` skips its flagged tests unless the environment sets `GATE_M11_ROOT`, `GATE_M11_MGMTKEY` and `GATE_M11_RESTORE` to 1. A run of both tiers takes about 11 hours, as of 2026-12-08. The fast tier took 5 h 49 min on 2026-12-01. The slow tier took 5 h 7 min: `gate:m9` took 4 h 18 min and `gate:m11` took 49 min, in two runs. The budget of `gate:m11` is `GATE_M11_BUDGET_MINUTES`, 30 minutes as of 2026-12-08. For each flag that is set, `gate.sh` adds the minutes of that test to its budget and its timeout.
The manual drills `gate:m4:rotate`, `gate:m5:soak` and `gate:m5:drill` do not run.

The slow tier needs these conditions for its whole run:

- The Mac runs on AC power, with the lid open or an external display connected.
  Every gate, `gate:m1` to `gate:m9` and `poc:gate`, refuses to start on battery power unless `GATE_ALLOW_BATTERY=1`.
- The keep-awake runs. Every `gate:*` task except the `gate:mN:repair` tasks starts it, and so does `poc:gate`.
  macOS still sleeps when the lid closes on battery power.
  At the end of each gate, the run prints the sleep and wake lines that the macOS power log recorded since the start.
- The owner unlocked the secret CLI.

The Colima VM clocks stop while the Mac sleeps, and `istio-agent` renews on the monotonic clock.
After a long sleep, a sidecar keeps an expired certificate. The `istio-proxy` liveness probe restarts only that container when its certificate has 2 hours or less left.
The egress gateway has no such probe, and `cell:verify` reports its certificate.
Do not run `cell:restart-mesh` in an island, because it deletes pods. Use it outside an island only.
`TestM9IslandsHold` samples each minute, and a sleep fails it with `mac_slept` when two samples lie more than 2 minutes apart.

#### A failed overnight run

1. Read the end of `build/gate/m9-samples.jsonl` and the test text in `build/gate-m9-<test>.json`. For `TestM9IslandsHold`, they name the phase, the last good sample and a sleep gap.
2. Run `mise run gate:m9:repair -- --check`. It lists each cut, the marker, an unsettled restore and the revoked test cells.
   It also lists the held and input entries, the `m9-` namespaces, the store breadcrumb and the test key of the API server.
   It lists a live lifetime that differs from `cells/dev-cp.env` too.
3. Run `mise run gate:m9:repair`. It heals every cut and waits until `dev-cp` is connected. Each wait lasts 10 minutes at most.
   It waits until `envd` holds no entry, runs `revoke -- clean`, and un-revokes the test cells.
   It repairs the API server of a key rotation test.
   It restores the SVID lifetime, and restarts `dev-cp` and each live cell.
   It deletes the `m9-` namespaces, and refills the bundle store of a cell that the store test emptied.
   It ends with `harness:status`.
4. If the repair stops because `envd` still holds entries, follow the runbook row for an entry that `mgmtd` refuses. Then run `mise run svid-ttl -- restore`.
5. To repeat one failed test at 1 hour, run `mise run gate:m9 -- -run '^<test>$'`.
6. Run `mise run svid-ttl -- show` to read the lifetimes of the file, the marker and the live server.

`mise run svid-ttl` switches the lifetime by hand.
`set <ttl>` writes the marker `build/gate/m9-svid-ttl` and runs `cell:up` of `dev-cp`.
`restore` removes the marker and restarts `dev-cp` and each live cell.
Both need `dev-cp` connected to `management`. The switch to 1 hour settles in about 3 minutes, and the restore in under 5 minutes.
Every other gate refuses while the marker exists.

## Approvals in the cell

A bundle set for a cell needs an approval from a person.
`mgmtd` signs the set, and an approver signs the same bytes with a separate key.
`celld` checks the approvals before it applies the set, so a compromised management plane cannot change a cell alone.

- An approver has an ID and a role, `platform` or `app`.
  A change to a platform component needs a platform approver. Any other change needs an approver of any role.
  The class comes from the components that differ from the set that the cell applied last.
  A component differs when its content, namespace, wave or list of ignored differences changes.
- The author of a set never approves it. `POC_AUTHOR` names the author, and its default is `harness`.
- The approver directory lists the approvers. It is a signed document with a version and the digest of the previous directory.
  Each cell record carries it, and `celld` keeps the held directory in ConfigMap `cell-ops-system/approval-state`.
- A directory change needs a signature of `mgmtd` and two approvers of the directory that the cell holds.
  A change that adds, removes or re-keys a platform approver, or gives the platform role, needs a platform approver among the two.
- Approvers also sign a floor for each target. The floor is a set version, and it rises when its set becomes healthy.
  A rollback never goes below the floor.
- A root guard in `celld` and `envd` reads the sync revision of the Application `root` every 10 seconds.
  When Argo CD synced another root, the guard moves the tag `root:current` to the signed root and logs `root_tag_restored`.

Only bundle sets for a cell need an approval.
Sets for `dev-cp`, the steps of the host service and `demo.append` operations need none.
A cell takes its first directory from a pin that `cell:up` writes, and it trusts that pin.

### Approver keys

The owner makes the approver keys once.
Each seed lives in the secret manager, and it moves only through pipes. No file, shell variable or log line holds it.

1. Set `POC_SECRET_READ_CMD`, `POC_SECRET_WRITE_CMD` and `POC_APPROVER_KEY` in `.envrc.local`.
2. Create each approver. Use at least two approvers, and make two of them `platform`:
   `mise run approver:create-key -- --id approver-a --role platform`
3. Run `mise run harness:up`. It stops at the directory step while `mgmtd` holds no directory.
4. Run `mise run approvers -- init`. It builds the first directory from `build/approvers/keys.env`, and each approver signs it.
5. Set `POC_APPROVER` in `.envrc.local` to one approver ID. Gates and `bundle -- publish` sign with this approver.
6. Run `mise run approver:check-key`. It prints `"match":true` when every seed fits `keys.env` and the directory.

`build/approvers/` holds public data only.
`mise run approver:rotate-key -- --id <id>` replaces one key. Add `--emergency` for a lost or leaked key.
`mise run approvers -- init` refuses while `mgmtd` holds a directory.

### Approve a set

`mise run bundle -- publish --target dev-cell-1 --wait` signs the set, and then it approves the set as `POC_APPROVER`.
Without `POC_APPROVER`, the task prints the approve command and exits 3. The set stays pending.
An approver then runs these tasks:

```sh
mise run approve -- pending
mise run approve -- show --target dev-cell-1
mise run approve -- sign --target dev-cell-1 --as approver-b
```

- `approve -- pending` prints one JSON line for each cell, with the pending set or `pending:false`.
- `approve -- show` prints what the approver signs: the target, the kind, the version, the author, the floor and the changed components.
  It then lists the signatures that count as approvals under `approvals:`. It lists every other signature under `other signatures:`, for example the signature of `mgmtd`.
- `approve -- sign` shows the set again and asks for a yes on a terminal. `--yes` skips the question.
  It refuses the author. `--print-only` prints the signature and posts nothing.
- `--expect-root` and `--expect-version` bind the approval to one set. The task then refuses any other pending set before it reads a seed.

`mgmtd` holds a set until its approvals pass, and then it wraps the set in an operation.
`bundle -- publish` signs each set of a cell with a floor that equals the version of the set.
After a reset of the version mark, the floor stops the replay of an older approved set.

### Change the directory

```sh
mise run approvers -- show
mise run approvers -- propose --add approver-d:app:<public key>
mise run approvers -- propose --remove approver-d
mise run approvers -- propose --role approver-d:platform
```

`approvers -- show` prints the directory that `mgmtd` holds and any pending change.
`propose` needs `POC_APPROVER` and one other approver with a key in `keys.env`. The removed approver never signs its own removal.
`propose` refuses while a change is pending.
`mise run approvers -- restore` writes the newest adopted directory to a `mgmtd` that lost its state.
It reads `build/approvers/directory.json`. Without that file, a person can choose a live cell as the source.
A forced directory keeps every cell behind. `gate:m10:repair` restores it.

### Runbook: approvals

Read the result first: `mise run mgmt -- bundle get --target <cell>`.
The result holds an outcome, a reason and a detail. `celld` also logs `bundle refused`.

| Reason, then detail | What it means | What to do |
| --- | --- | --- |
| `approval_missing`, `no_directory` | The cell holds no approver directory | Run `CELL=<cell> mise run cell:up`, which writes the pin. Then publish again |
| `approval_missing`, `none` | The set has no approval that counts | Run `mise run approve -- sign --target <cell>` |
| `approval_missing`, `signature` | An approval does not verify, or the envelope does not decode | Sign the set again. Do not edit the envelope |
| `approval_missing`, `unknown_approver` | The approver is not in the directory that the cell holds | Check the directory with `mise run approvers -- show`. A new approver needs a directory change first |
| `approval_missing`, `self` | The approver is the author of the set | Approve with another approver, or change `POC_AUTHOR` |
| `approval_missing`, `role` | The changed components need a platform approver, and the approver has the role `app` | Approve with a `platform` approver |
| `version_old`, `floor` | The set is below the floor that the cell holds | Publish again. `mgmtd` gives a version above the floor |
| `payload_invalid`, `floor` | The floor of the statement is above the set version, or in another epoch | Sign the set again |
| Outcome `rolled_back`, detail `floor` | The last good set is below the floor, so the rollback stopped | Publish a new set |

A directory refusal does not appear in a result. `celld` counts it in `celld.approvers.refused` and logs `approvers_refused` with a detail and a source.
The source is `record` or `pin`.

| Detail | What it means | What to do |
| --- | --- | --- |
| `decode` | The directory or its envelope does not decode, or it breaks a shape rule | Read the log line. Restore the directory with `mise run approvers -- restore` |
| `env` | The directory names another environment | Check the environment name in the directory |
| `signers` | The change lacks the signature of `mgmtd`, or two approvers of the held directory | Propose the change again with two other approvers |
| `version` | The directory is not the next version of the held one | Read `approvers -- show`, and propose again from the current version |
| `previous` | The digest of the previous directory differs from the held one | Do the same as for `version` |
| `conflict` | A directory repeats the held version with other content | Run `mise run approvers -- restore` |
| `unpinned` | The cell holds no directory and has no pin | Run `CELL=<cell> mise run cell:up` |
| `record` | The cell record does not verify, or it names another cell or environment | Run `CELL=<cell> mise run cell:up` |
| `state` | The stored approval state does not decode | Recover the cell with the steps of the second case below. The next record or the pin gives a directory |

A failed read or write of the approval state is not a refusal.
The set fails with an error and retries. The log line names the read or the write.

Four more cases:

- A cell that lags shows in `harness:status` after 10 minutes. The Cells table of Cell health overview shows it too.
  The cell applies the newer directory on its next record frame. Read the line `approvers_refused` in the log of `celld`.
- A cell that is more than 8 directory changes behind cannot reach the current directory from a record frame.
  Scale `celld` to 0 with `scripts/harness-replicas.sh <cell> cell-identity-system deployment/celld 0`, because a running `celld` writes the ConfigMap again from memory.
  Wait until no `celld` pod is left.
  Delete ConfigMap `cell-ops-system/approval-state`, which also drops the held floor.
  Then scale `celld` to 1.
  The cell then takes the current pin. A held cell refuses a pin that is two or more versions ahead.
- A lost pin leaves a new cell with no directory. `CELL=<cell> mise run cell:up` writes the pin once more.
  `celld` reads the pin only at start, so the render restarts the pod when the pin changes.
- The guard moves a foreign root tag back to the signed root. The foreign root runs for up to one Argo CD poll and 10 seconds.
  `celld` logs `root_tag_restored` with the fields `seen` and `want`.
  `cell:publish` with `BUNDLE_PUBLISH_UNSIGNED=1` pauses the guard with the annotation `cell.poc.internal/root-guard=paused` on ConfigMap `bundle-state`.
  The next write of the engine removes the annotation.

#### What the approvals do not cover

- A writer of ConfigMaps in `cell-ops-system` can lower the floor.
  While `celld` runs, it takes a directory from that ConfigMap only as the next link of the held directory.
  A writer can still replace the held directory while `celld` is down, because the cell then takes the ConfigMap on trust.
- A floor that a writer lowers while `celld` is down leaves no signal. A write of the harness or of an administrator does the same.
  The writer chooses the name of the field manager `harness-floor`, so the name is no control. The RBAC of the ConfigMap is the control.
  A writer of ConfigMaps in `cell-ops-system` can also move the tag to an older signed root through the guard, with no `mgmtd` and no approval.
  The guard restores only a root that the bundle mirror holds by digest, so the writer can choose among mirrored roots.
- The guard cannot protect a bootstrap `good[0]`, because the mirror never holds it.
- A compromised `mgmtd` can withhold the removal of an approver, because a removal reaches a cell through `mgmtd`. A cell takes a removal that two approvers sign with no signature of `mgmtd`. It also takes any directory change that three recovery keys sign.
- The recovery for a cell more than 8 changes behind takes the current pin on trust. It trusts `mgmtd`, as a first directory does.
- After a reset of the version mark, only a signed floor stops the replay of an older approved set. `bundle -- publish` signs one for each set.
- `approvers -- restore` with no cache reads the approval state of one cell. A writer of that ConfigMap can plant a directory there.
- A `celld` image from before M10 cannot read the new fields of the state. Use it again only with a state that the old image wrote.
- An earlier M10 image of `celld` cannot read the state either, once the new image writes `specs` or `floor`. It is no rollback target.
- A state that an earlier image wrote has no spec digests. After the update of `celld`, the first set on each cell needs a platform approver.
  `mgmtd` still serves an app-only set that an app approver signed, and the cell refuses it with the detail `role`.
- The author comes from the caller of `mgmtd`, with no proof. An approval has no expiry.
- The Sigstore bundle carries the signature of `mgmtd` only, so `cosign` checks no approval.

### Gate of M10

`mise run gate:m10` runs the end-to-end tests of this section. Build the images first with `mise run images`.
It needs `POC_APPROVER` in `.envrc.local`, and it exits with status 3 without it.
The task runs the repair checks of M6 to M10 and the image check of M8. Then it runs the tests whose names start with `TestM10`.
Afterwards it scans the logs for a token.
`GATE_M10_BUDGET_MINUTES` is 65, and `GATE_M10_TEST_TIMEOUT_MINUTES` is 130.
The budget is 1.5 times the slower of two clean runs, 2514 s on 2026-12-01, rounded up to 5 minutes. The timeout is twice the budget.
A Go timeout skips every cleanup, so run `gate:m10:repair` after a timeout.

The gate makes these checks:

1. `TestM10ApprovalRules` covers a set with no approval, a self-approval, the wrong role, an unknown approver and an approval of another item.
2. `TestM10Floor` raises the floor and checks that a replay and a repair stay above it.
3. `TestM10DirectoryChange` and `TestM10DirectoryFirstOnReconnect` change the directory, and check that the change applies before queued work.
4. `TestM10RootTagMoved` moves the tag to a foreign root, and waits for the guard to put it back.
5. `TestM10ApprovalRefusedAlert`, `TestM10RootTagRestoredAlert` and `TestM10ApproversLagAlert` make each new rule fire and clear.

A floor rollback also fires the rule "Set not applied, or a rollback".

`mise run gate:m10:repair` heals each cut, restores a forced directory, drops a pending one and adds each removed approver again.
It closes the expired operations, restores a raised floor, removes a guard pause and deletes the namespaces `m10-*`.
It publishes the hydrated set of each target in `build/gate/m10-targets`, and then waits for `harness:status`.
`mise run gate:m10:repair -- --check` only reports, and it fails with the repair command when it finds a trace.
`mise run poc:gate -- fast` runs `gate:m10` after `gate:m8`, and before `gate:m12`, `gate:m15` and `gate:m13`.

## Key sets and recovery

A key set is a signed list of keys with a version.
`mgmtd` puts the newest sets of each class into the record of each cell.
`celld` checks the signers of each set against the set that it holds. It applies the set before any other work.
A cell never takes a lower version, and it never skips a version.

Three classes of sets exist:

| Class | Holds | Who signs a change |
| --- | --- | --- |
| `recovery` | The five recovery keys | Three other recovery keys and the new key |
| `mgmt-keys` | The signing keys of `mgmtd` | Planned: `mgmtd` and two platform approvers. Emergency: three recovery keys |
| `env-roots` | The root certificates of `dev-cp` | Three recovery keys |

Three recovery keys make a quorum.
Two signatures fail, and a key that signs twice counts once.
Each version holds an epoch and a counter.
Only an epoch statement with three recovery signatures raises the epoch.
A rotation of a key keeps the epoch and raises the counter.
A record carries at most four sets of each class.
`mgmtd` trims each chain to the sets that every live cell acknowledged, and it keeps the newest set.

A cell reports the version of each class in its status, and that report is the acknowledgement.
`mgmtd` refuses the next change of a class until each live cell acknowledges the held version.
A revoked or retired cell does not count.
A cell in an island applies the sets of its record before its first claim after the heal.

`mgmtd` also compares its state with the marks that envd, the gateway and the cells report.
It signs nothing while a reported mark is above its own state.
The field `behind` of `mise run mgmt -- status` shows this, and the field `marks` lists each pair.

### The recovery keys

The five seeds live in the secret manager, one remote key for each index.
Each signature runs in its own process, and that process reads one seed in a pipe.
A seed lives only in a pipe.
`build/recovery/keys.env` holds public data only.
The settings in `.envrc.local` are `POC_RECOVERY_ITEM` and `POC_RECOVERY_SIGNERS`, which names three indices and defaults to `1,2,3`.

| Command | What it does |
| --- | --- |
| `mise run recovery:create-key -- --index <1 to 5>` | Writes a new seed, reads it to check it, and writes `keys.env`. It refuses an index that `keys.env` holds |
| `mise run recovery:restore-key` | Compares each seed with `keys.env` |
| `mise run recovery:check-key` | Compares each seed with `keys.env` and with the recovery set of `mgmtd`. It prints one JSON line with `match` |
| `mise run recovery:rotate-key -- --index <n>` | Writes a new seed for one index, and three other indices sign the new set. It reads no seed of the index `n` |
| `mise run keysets -- init` | Makes the first version of the three classes. It refuses while `mgmtd` holds a set |
| `mise run keysets -- show [--write]` | Prints the versions, the acknowledgements and the classes that wait for a signature. With `--write` it also records each held set in `build/keysets` |
| `mise run keysets -- restore` | Restores held sets into a `mgmtd` that lost its state, one link at a time |
| `mise run keysets -- mgmt-key` | Lets the quorum add the key of `mgmtd` to the `mgmt-keys` set when it is outside |
| `mise run keysets -- approve [--as <id>]` | Lets a platform approver sign the `mgmt-keys` set of a planned change that waits for a signature |
| `mise run epoch -- show` | Prints the epoch of `mgmtd`, the highest reported epoch and the statement that waits for a signature |
| `mise run epoch -- bump [--signers a,b,c]` | Raises the epoch with three recovery keys |
| `mise run mgmt:resume` | Lets `mgmtd` sign after a restore. [Back up and restore](#back-up-and-restore) describes it |

A rotation of a recovery key leaves the old seed in the secret manager. Delete it there by hand.
Each key set command signs only the payload that `keysetctl` built. A `mgmtd` that holds another payload gets no signature.
`mise run keysetctl` runs that tool, and its source is in `cmd/keysetctl`.

A cell takes its first key sets from its pin on trust.
The render of a cell writes ConfigMap `keysets-pin`. The render of `dev-cp` writes the pin of envd for the recovery set.
A render compares the recovery set of `mgmtd` with `build/recovery/keys.env`, and it stops at the first index that differs.
A pin never replaces a set that a cell holds.

The M15 generator adds panels for versions, roots of each cell, epochs, refusals and the queue.
Five alert rules cover this section: `poc-keyset-refused`, `poc-keyset-unacked`, `poc-state-behind`, `poc-keys-held` and `poc-gateway-restoring`.

### Rotate the root of dev-cp

`mise run pki:rotate-root` replaces the root CA of the SPIRE server in `dev-cp`.
The owner runs it. It reads no root CA key, and it makes the new root in memory.
The quorum signs the step that adds the new root and the step that retires the old one.
The steps run in this order:

1. `add` makes a new root and a staged intermediate that it signs. It writes the new root to the secret manager at `<POC_ROOT_CA_ITEM>/root-<UTC time>`. It writes one staged intermediate for each SPIRE server to `dev-cp/spire-server-<n>/next-intermediate-key` and `next-intermediate-cert`. The writes run one at a time, because the secret manager refuses parallel writes. Then the quorum signs an `env-roots` set with both roots. The task syncs the Secret, restarts the SPIRE servers one at a time, and checks that the bundle of each server holds both roots. Last it renders `dev-cp` and the management copies, and it waits until each cell acknowledges the set.
2. `switch` checks that the held set holds the new root and that each cell acknowledged it. It copies the staged intermediate of each server into `dev-cp/spire-server-<n>/intermediate-key` and `intermediate-cert`, and syncs the Secret. It restarts the SPIRE servers one at a time. After each restart, it checks that the active authority of that server has the subject key ID of its staged certificate. A mismatch stops the step with exit status 1. A SPIRE server keeps its cached CA when a reload fails.
3. `retire` waits one SVID lifetime after the switch. Then the quorum signs an `env-roots` set with the new root alone. The task waits until each cell acknowledges it.

Run `mise run pki:rotate-root` alone to run the three steps in order.
Run `mise run pki:rotate-root -- --step add|switch|retire` for one step.
A run that stops continues from its step when you run the task a second time.
With `--emergency`, each proposal is an emergency change that skips the change gate of `mgmtd`. No step waits for an acknowledgement.
A cell in an island then trusts the old root until it reconnects.
The task prints one JSON line with the digests of both roots, the versions of the `env-roots` set and the seconds of each step.

The step `retire` exits with status 4 in one case. `mgmtd` holds the retire set, and a cell that did not acknowledge has no stream at the gateway.
That cell is an island, and it keeps both roots until it reconnects.
The task prints the cell, the version and the command to resume.
Run the same command after the heal. It only waits for the acknowledgement and then records `RETIRE_ACKED`. For the step alone, run `mise run pki:rotate-root -- --step retire`.
After the heal, the cell applies the retire set before its first claim. The cell needs no render.

`celld` writes the roots of the held `env-roots` set into four trust bundles of its cell. It restarts the four Deployments that read a bundle at start.
Its Roles let it update those four ConfigMaps and patch those four Deployments by name, and nothing more.
The management copies of the `dev-cp` root and the bootstrap bundles of `dev-cp` change through renders of the task.
The root of `management` keeps `mise run mgmt:rotate-ca`.

The settings in `.envrc.local` are `POC_SECRET_READ_CMD`, `POC_SECRET_WRITE_CMD`, `POC_RECOVERY_SIGNERS`, `POC_ROOT_CA` (only while `build/pki/root.env` is absent) and `POC_ROOT_CA_ITEM`.
`PKI_ROOT_DAYS` (365) and `PKI_INTERMEDIATE_DAYS` (30) set the validity.
`PKI_ROTATE_CHECK_WAIT` (120) and `PKI_ROTATE_ACK_WAIT` (300) bound the waits in seconds, and `PKI_ROTATE_SVID_TTL` overrides the SVID lifetime that `retire` waits for.
`build/pki/root-next.env` names a root that `add` made and `switch` did not finish, and `build/pki/root.env` names the active root.
A failure after a write prints the remote keys that exist, so that the owner can delete them.

Measured on 2026-12-05, with `dev-cell-2` in an island: `add` took 5 minutes 13 seconds, and `switch` took 1 minute 22 seconds.
The first run of `retire` took 5 minutes 28 seconds and exited with status 4 for the island cell.
After the heal, the second run of `retire` took 2 minutes 1 second.
The checks of the root rotation in `gate:m11` took 15 minutes 4 seconds in total.

Each SPIRE server keeps a retired root in its bundle until the root expires.
SPIRE agents still receive it, and only the cell trust bundles drop it.
`upstreamauthority taint` and `revoke` cannot name a root that an intermediate signs, so the task runs neither.
`build/pki/retired-roots.env` lists each retired root with its end time. A later rotation expects those extra roots in the server bundle.

### Back up and restore

`mgmtd` and the cell gateway copy their stores onto their own volumes.
A copy lives on the volume of its store, so a lost volume loses its copies.
Each store keeps the newest three copies. The store file of the gateway is `queue.db`, and that of `mgmtd` is `state.json`.
A copy of the store of `mgmtd` holds the state and no key file.
A copy of the gateway store holds cell tokens, so treat it as a secret.
A backup refuses with `no_space` when the volume has less than twice the size of the copy free.
`local-path` sets no quota, so that check reads the free space of the node disk.
On 2026-12-05 the state of `mgmtd` held 3.4 MB and the gateway store 6.1 MB.

| Store | Make and list copies | Restore |
| --- | --- | --- |
| `mgmtd` | `mise run mgmt -- backup`, `mise run mgmt -- backups` | `mise run mgmt:restore-state -- --from <name>`, then `mise run mgmt:resume` |
| Cell gateway | `mise run gw -- backup`, `mise run gw -- backups` | `mise run gw:restore -- --from <name>` |

Each restore task scales its workload to 0 and waits until the pod is gone.
It runs a one-shot Job with the image of the workload, because the image has no shell.
The Job moves the live file to `<file>.replaced-<UTC time>` and copies the backup in place.
It deletes nothing and moves no key file.
The task then scales the workload to 1 and prints one JSON line.
A failure or an interrupt scales the workload back to 1.
The name must be `state.json.backup-<UTC time>` or `queue.db.backup-<UTC time>`, and the task checks it against the list before it scales anything.
A killed Job can leave a file `state.json.restore-<random>` or `queue.db.restore-<random>` on the volume.
The file stays on the volume and takes the space of one copy.

A restored `mgmtd` starts behind and signs nothing.
Its state is older than a mark that envd, the gateway or a cell reports.
`mise run mgmt:resume` lets it sign in these steps. Each step is safe to repeat:

1. It raises the epoch with three recovery keys, above every reported epoch. The epoch calls need a report since the start from envd and from each bound cell. The task repeats the step until the reports arrive.
2. It restores the key sets from `build/keysets`, or from a cell, link by link.
3. It restores the approver directory from `build/approvers`, or from a cell.
4. It lets the quorum add the key of `mgmtd` to the `mgmt-keys` set when the key is outside.
5. It polls `mgmt -- status` until `behind` is false. `--wait <seconds>` or `POC_RESUME_WAIT` bounds this wait, and the default is 600.

The revocations that envd holds merge into `mgmtd` at the epoch bump. A restore never loses a revocation.
`--signers a,b,c` or `POC_RECOVERY_SIGNERS` names the three signers.
After a restore, envd refuses the old spec with `revision_old`, and a spec at a higher epoch with `epoch_unproven`.
The detail is `missing` for a spec with no statement, and `quorum` for a statement with fewer than three signatures.
The host service refuses a spec at a higher epoch with `epoch_unproven` in the same way, and logs `spec_denied`.
`mise run hostsvc:serve -- sync` gives it the recovery set, which is public data.
A host service with the old binary keeps the revision of a forced epoch after the bump.
A restart with the new binary drops that spec. Run `mise run hostsvc:serve -- spec --reset` when its revision is above the one that `mgmtd` signed.
The command moves `spec.json` aside and refuses while a step runs a stage.
`hostsvc:serve -- status` shows `recovery_version`. A status problem names a version that differs from `mgmtd` or envd.
A restored `mgmtd` stays refused until the quorum bumps the epoch.

A restored gateway gets a new store ID, so each lease of the copy fails with `lease_other_store`.
Its queue epoch rises above the epoch of the store and above the epoch of the copy.
Until the next sync of envd, it answers each hello with `restoring`.
Envd then sends the records and the local revocations a second time. The gateway logs `queue_restored` with the count of revocations.
`mise run gw -- status` shows `restoring` and `restoredAt`.
A cell with a local revocation gets `cell_revoked` at its first hello after that sync.
A gateway keeps the answer `restoring` while envd does not run.

### Runbook: key sets and recovery

| Symptom | Cause and fix |
| --- | --- |
| `keyset_refused` with the detail `version` | The set has a lower or skipped version. A cell takes the next version only |
| `keyset_refused` with the detail `signers` | The signatures do not meet the rule of the class. A quorum needs three distinct recovery keys |
| `keyset_refused` with the detail `previous` or `conflict` | The set does not chain from the held set, or it is a second payload at one version |
| `keyset_refused` with the detail `epoch` | The set has an epoch that the held floor does not cover. Only a statement with three recovery signatures raises it |
| `decode`, `env`, `class` or `shape` | The envelope is malformed, or it names another environment or class |
| `not_acknowledged` from `mgmtd` | A live cell has not acknowledged the held version. Run `mise run keysets -- show`. A cell in an island acknowledges after its heal |
| `state_behind` from `mgmtd` | A reported mark is above the state of `mgmtd`. Run `mise run mgmt -- status`, read `marks`, and run `mise run mgmt:resume` |
| `keyset_held` from `mise run mgmt -- rotate-key` | A `mgmt-keys` set is held, and a key outside it makes each cell refuse records. Use `mise run mgmt -- rotate-signing-key` |
| `signing_key_not_in_set` in the log of `mgmtd` | The signing key file is not in the held `mgmt-keys` set. A replaced key file blocks the plane, and `mgmt:resume` does not unblock it, because the quorum calls refuse while the plane is blocked. A blocked plane recovers only with a key from its set. After a `reset-state`, run `mise run mgmt:restore-state -- --undo-reset <public key>`, which puts the old key and state back |
| `keys_held` from `mise run mgmt -- keycheck` | A cluster has more than two new keys. A platform approver runs `mise run approve -- keys --cell <cell>` within 1 hour. An approver with another role gets `approval_missing: role` |
| A cell in `recordFramesRefused` of `mgmt -- status` | The record frame of that cell passed 64 KiB, so the cell gets no key sets. A cell that lags keeps long chains. Make it acknowledge, or revoke or retire it |
| The server bundle of `dev-cp` holds an old root after `retire` | Expected. See [Rotate the root of dev-cp](#rotate-the-root-of-dev-cp) |
| `a newer set waits for a render` in `cell:verify` | The live pin of the cell differs from the newest set. A pin that trails the held set on its chain passes. Run the command that the message prints |
| The render stops with `differs from ... keys.env at index <n>` | `build/recovery/keys.env` and the recovery set of `mgmtd` differ at that index. A `keys.env` with fewer than five indices causes this too, because the set holds five keys. Run `mise run recovery:check-key`, and make the missing keys with `recovery:create-key` |

A few facts decide how to repair a stuck rotation.

- One silent bound cell blocks an epoch bump and each change of a class, because `mgmtd` waits for its report or acknowledgement. Revoke or retire a dead cell first.
- A rotation of a recovery key that signed the held epoch statement needs a new quorum statement before the next bump. Run `mise run epoch -- bump` after the rotation.
- With a held `mgmt-keys` set, a replaced key file outside the set blocks the plane with `signing_key_not_in_set`.
- A signer needs an index in `keys.env`. With fewer than five indices, each render stops at the first index that differs from the recovery set.
- A restored state can be older than a rotation of a recovery key. The default signers of `mgmt:resume` can then include an index whose seed does not fit the set. The bump fails with `signers`. Name three other indices with `--signers a,b,c`.
- A gateway row of an operation that `mgmtd` closed stays until a replay. Run `mise run gw -- enqueue --cell <cell> --replay` with the envelope from `mise run mgmt -- op get <id>` on standard input. `celld` answers `expired`, and the row ends.
- A cell that holds a set above `mgmtd` after a mutated run blocks every signature of `mgmtd` with `state_behind`. Delete ConfigMap `cell-ops-system/keyset-state` in that cell, and run `HARNESS_ONLY=cell-identity CELL=<cell> mise run cell:restart`. The cell then takes its sets from its pin and its record. `mgmt:resume` cannot do this, because the bad link fails the signer rule of `mgmtd`.
- A cell that reports marks far above `mgmtd` stops every signature, also its own revoke. Run `mise run revoke -- local --cell <cell>`, so that `envd` reports the entry and `mgmtd` ignores the marks of the cell. Then run `mise run mgmt -- revoke --cell <cell>`. This second revoke can answer "already revoked".
- The chain files `build/keysets/<class>.chain.json` are unsigned local evidence. `bundle -- verify` and `cell:verify` read them to tell a planned retired key from a removed key. Each cell checks its own sets. A file with a gap counts as a break, and keys that drop across a break count as removed. Run `mise run keysets -- show --write` to start a chain file again.
- After an emergency rotation of the signing key, a cell root that the removed key signed fails `bundle -- verify`. Run the `republish` commands that the rotation printed.
- A mutation build uses `POC_IMAGES_OVERLAY=<absolute path to an overlay JSON file> mise run images`. `build/images.env` then holds the line `# overlay`. `gate:m11` refuses to start while that line stands, because its Phase 0 check reports a trace. Run one test directly with `go test -tags e2e -count=1 -run '^<Test>$' ./test/e2e/`, with `.envrc.local` loaded and `POC_APPROVER` exported. A direct run skips the checks of Phase 0, so run `mise run gate:m11:repair -- --check` by hand first, and keep the Mac awake. Restore the plain images with `mise run images`, and run `mise run gate:m11:repair`.

### Gate of M11

`mise run gate:m11` runs the end-to-end tests of this section. Build the images first with `mise run images`.
It needs `POC_APPROVER` in `.envrc.local`, and it exits with status 3 without it.
It runs the repair checks of M6 to M11 and the image check of M8. Then it runs the tests whose names start with `TestM11`.
Afterwards it scans the logs for a token. Add `-- -run <pattern>` to run one test.
Three groups of tests run only with a flag, because each rotates a live key or restores a store:

| Flag | Tests | Added to the test timeout |
| --- | --- | --- |
| `GATE_M11_ROOT=1` | `TestM11RootRotationIsland` | 250 minutes |
| `GATE_M11_MGMTKEY=1` | `TestM11PlannedKeyRotation`, `TestM11QuorumKeyRemoval` | 210 minutes |
| `GATE_M11_RESTORE=1` | `TestM11OldBackupRefused` | 300 minutes |

`gate.sh` fails when `-run` names a flagged test and the flag is unset.
`TestM11QueueRestore` and `TestM11ManyNewKeysNeedApprover` always run. `TestM11RepairEnvRoots` is a repair helper that runs only with `GATE_M11_REPAIR_ENVROOTS=1`.
`GATE_M11_BUDGET_MINUTES` is 30, and `GATE_M11_TEST_TIMEOUT_MINUTES` is 60, as of 2026-12-08. The budget is 1.5 times the slower of two clean test runs with no flag, rounded up to 5 minutes.
A Go timeout skips every cleanup, so run `gate:m11:repair` after a timeout.

The gate makes these checks:

1. `TestM11RootRotationIsland` rotates the root of `dev-cp` while `dev-cell-2` is in an island. The connected cell holds the new root alone, and the island cell holds both roots until the heal. After the heal it adopts the set before it claims the queued operation.
2. `TestM11KeysetRules` serves five bad sets: a lower version, a set that only `mgmtd` signs, two quorum signatures, one key twice and a skipped counter. Each cell refuses each one with its detail. A valid change reaches each cell and envd.
3. `TestM11OldBackupRefused` restores an old backup of `mgmtd`. It stays behind, envd refuses its spec, and a forced epoch and a statement with two signatures fail. A quorum bump lets it sign.
4. `TestM11QueueRestore` restores the gateway store while `dev-cp` has no link to `management`. The queue epoch rises, no hello passes before `queue_restored`, and a local revocation applies a second time. An operation that applies once after the restore is no proof of a replay check. The copy holds that operation as done.
5. Two recovery signatures fail where three are needed. `TestM11KeysetRules/two_quorum` serves a set with two, and each cell refuses it with `signers`. `TestM11OldBackupRefused/two_quorum` serves an epoch statement with two, and envd refuses it with `epoch_unproven quorum`.

`TestM11PlannedKeyRotation` rotates the key of `mgmtd` with two approvers and no cell pass.
`TestM11QuorumKeyRemoval` removes the key with the quorum while a cell is in an island.
`TestM11ManyNewKeysNeedApprover` changes the keys of the API server of `dev-cell-1`. It checks that more than two new keys wait for a platform approver and that an app approver gets `approval_missing: role`.
That test restarts the API server and the control plane of `dev-cell-1` in every run. This takes 10 to 15 minutes.

`mise run gate:m11:repair` builds the images with no overlay and updates the workloads.
It heals each cut and ends a restore with `mgmt:resume`.
It restores the sets that `mgmtd` holds after a forced set. It finishes a root rotation or a key rotation that is in flight.
It approves the held cluster keys that a test recorded and repairs the API server of `dev-cell-1`.
It deletes the namespaces `m11-*` and waits for `harness:status`.
`mise run gate:m11:repair -- --check` only reports, and it fails with the repair command when it finds a trace.
A forced class that no marker names is an owner action, and the repair reports it with the command.
`gate:m11:repair` keeps the marker `build/gate/m11-root` while a cell is still an island and exits with status 1. A later run finishes the rotation after the cell reconnects.
The repair removes a marker for a rotation that is not in flight, and logs it.
A hold of `dev-cell-1` that no marker records is dropped, because the repair restores the API server.
The gate needs `POC_APPROVER`, and for the root rotation and the key rotation it also needs `POC_RECOVERY_SIGNERS` and `POC_ROTATE_APPROVERS`.
`mise run poc:gate -- slow` runs `gate:m9` and `gate:m11`.
As of 2026-12-08, `gate:m11` with no flag took 1016 s and 1067 s. With `GATE_M11_MGMTKEY=1` and `GATE_M11_RESTORE=1` it took 2962 s. `harness:status` can fail for up to 5 minutes after the gate, while the collectors send the telemetry of the queue restore test. Run it again.

## Least privilege

M12 limits who runs, reads and writes what in a cluster.
Seven ValidatingAdmissionPolicies do this in `dev-cp`, `management` and both cells. `rogue` holds none.
In `management`, `platform-cluster-objects` holds only the rule for webhook configurations.
The harness is the kind admin user (`kubernetes-admin` in the group `kubeadm:cluster-admins`).
No other identity marks the harness, so every cluster admin holds each identity of its cluster.

| Policy | What it refuses |
| --- | --- |
| `identity-pods` | A workload that runs as an identity account, unless the harness wrote it. Only the workload controller of its kind creates the pod. A powerful upstream account, such as the Argo CD controller or `istiod`, runs only in its own pinned workload. Only the harness, the Argo CD controller or the workload controller of its kind changes the pod template of such a workload. `istiod` writes only the Deployments that one of its Gateways owns, in a namespace with no guarded account |
| `identity-tokens` | A token for such an account, unless it comes from its own pod, the kubelet or the harness. A legacy token Secret fails too |
| `identity-connect` | Exec, attach, port forward, proxy and ephemeral containers on those pods, and `nodes/proxy`. Only the harness does these |
| `exposure-limits` | NodePort, LoadBalancer, `externalIPs`, load balancer status, `hostNetwork`, `hostPort`, `hostPath`, `hostPID`, `hostIPC` and privileged containers, outside an exact list |
| `namespace-default-deny` | A pod in a namespace with no NetworkPolicy `default-deny` of the right shape |
| `harness-writers` | A write to a ConfigMap or Secret of the harness by an account that the rules file does not list for it |
| `platform-cluster-objects` | A write by the Argo CD controller to a cluster RBAC or webhook object that `allow.json` does not list. It also refuses a change to the pinned role reference, subjects or targets, and an `aggregate-to` label on a ClusterRole. Every other writer of a webhook configuration fails, except the harness. `istiod` may change only `caBundle` of its own three configurations, and `failurePolicy` of a validating one |

A refusal starts with the name of the policy and a colon, for example `exposure-limits: hostPath`.
The policy `celld-owner-restart-only` in each cell is a separate policy from M11. It limits what `celld` writes to its four trust bundles and their Deployments.

### The rules file

`internal/admission/rules.json` holds the rules of the three roles: `cell`, `cp` (`dev-cp`) and `open` (`management`).
Each role lists its privileged accounts with their pinned workloads. It also lists the pod name prefixes that `identity-connect` guards, the exposure list and the writers of harness ConfigMaps and Secrets.
The subject lists in the cell env files add the identity accounts: `SPIRE_CELL_SUBJECTS` and `SPIRE_LOCAL_WORKLOADS`.
A new account, node port, host field or writer joins the rules file in the same change.
`bundlectl admission` reads the file and renders the policies. The harness component `admission` applies them.
After a change, run this command in each cluster of the role:

```sh
HARNESS_ONLY=admission CELL=<cluster> mise run cell:up
```

`cell:up` applies the component `admission` last, after the link phase.
`harness:readdress` renders it again, because the rules of `kube-system` hold the node addresses.

### Flows of kube-system and the key service

Every namespace has `default-deny`, and `kube-system` too. These flows have their own rules:

| Flow | From | To | Port |
| --- | --- | --- | --- |
| N49 | Every pod | CoreDNS | 53, TCP and UDP |
| N50 | CoreDNS | The Lima host resolver `192.168.5.2/32`, and `127.0.0.11/32` on the two Docker DNS ports of the node | 53 and the ports in `build/<cluster>/facts.env` |
| N51 | CoreDNS and the local-path provisioner | The node address | 6443 |
| N52 | The node address | CoreDNS | 8080 and 8181 |
| N53 | The `kms-plugin` static pod of each node | `kmsd` on the Mac, at `host.docker.internal` | `KMSD_PORT` (17447), over mTLS |
| N54 | `kmsd` | The collector of `management`, through a supervised `kubectl port-forward` | `KMSD_OTLP_PORT` (17448) |

The rules N50 to N52 hold node addresses and Docker DNS ports, which change when a node container restarts.
`kube-system` has no rule for port 9153 (metrics).
A host network pod has no NetworkPolicy, so mTLS is the only control for N53.
N54 needs no NetworkPolicy rule, because the port-forward enters the pod through the kubelet.

### Warn mode and break glass

`ADMISSION_WARN_ONLY=1` binds the policies with the action Warn.
The API server then lets each request pass, and the client prints a warn message.
Use it to introduce the policies, and as the break glass when a policy refuses a system object:

```sh
ADMISSION_WARN_ONLY=1 HARNESS_ONLY=admission CELL=<cluster> mise run cell:up
```

Repair the cause. Then run the same command with the variable unset.
`cell:verify` and `harness:status` fail while a binding of `admission` only warns, and they print the command.

`namespace-default-deny` is the exception.
A namespace with no `default-deny` has no parameter object, and the API server refuses the pod whatever the action is.
The client error reads `no params found for policy binding`.
The API server counter `apiserver_validating_admission_policy_check_total` does not count this refusal, so the dashboard panel of admission denials does not show it.
`cell:verify` and the output of each gate show it.

Because of this, `cell:up` applies `default-deny` to every namespace first.
It applies the binding of `namespace-default-deny` only after the check `default_deny_everywhere` finds no namespace without it.
The break glass of this one policy is a delete of its binding by the harness:

```sh
kubectl --context kind-<cluster> delete validatingadmissionpolicybinding namespace-default-deny
```

Add the absent NetworkPolicy. Then run `HARNESS_ONLY=admission CELL=<cluster> mise run cell:up` again.

### Platform bundles

The class `platform` adds only the cluster RBAC and webhook objects that `internal/bundle/allow.json` lists.
Each listed ClusterRole and webhook has a pinned content digest.
The policy `platform-cluster-objects` checks the names, the role references, the subjects and the webhook targets when the Argo CD controller writes.
The engine of `celld` and `envd` checks the content digests.
The same policy guards the webhook configurations of every cluster. Only the harness and the Argo CD controller write them.
`istiod` may update only `istio-sidecar-injector`, `istio-validator-istio-system` and `istiod-default-validator`. The update may change `caBundle`, and `failurePolicy` of a validating configuration. The policy compares each field with the old object.
The External Secrets webhook and cert controller are off in this PoC, so no other component maintains a `caBundle`.
The narrowed ClusterRole of the Argo CD controller has no `impersonate`, `escalate` or `bind` verb.
In `dev-cp` and the cells, it can create any admission policy or binding, and it can change or delete only its own two guards. In `management`, it writes the whole admission group.
A CRD group that Argo CD reads needs an entry in `readGroups` of `cmd/bundlectl/controller_role.go`. Argo CD skips a missed group quietly, so the render test is the main guard.

### The kind bootstrap token

kind leaves a bootstrap token Secret in `kube-system` after `kubeadm init`.
A peer on the kind network could use it to ask for a node client certificate, which `kmsd` and `identity-tokens` trust.
The host service deletes each Secret of type `bootstrap.kubernetes.io/token` at every `hostsvc up`, for a new and an existing cluster.
A single-node cluster never joins a node, so nothing needs the token later.
`cell:verify` fails while one exists, and `harness:status` reports it through its verify run. Run `mise run hostsvc -- up --only <cluster>` to delete it.

### Runbook: least privilege

| Symptom | Cause | Fix |
| --- | --- | --- |
| A system pod, such as `coredns`, `kindnet` or `kms-plugin`, does not start after a restart, and the event starts with a policy name | The pod or its workload is not in the rules file | Read the message. Add the entry to `internal/admission/rules.json`. Run the `cell:up` command above in each cluster of the role. To start the pod at once, use warn mode first |
| Argo CD refuses a sync after a chart update, with `platform-cluster-objects:` in the Application message, or a set ends `component_not_allowed` | The chart adds a cluster object, or changes the content of a pinned one | Review the change. Run `mise run test -- ./test/render -run TestClusterContentPinsMatchRenders`. Copy the printed digest into `internal/bundle/allow.json`. Then follow the row for `allow.json` in [After a change](#after-a-change) |
| The API server refuses a pod with `no params found for policy binding` | The namespace has no NetworkPolicy `default-deny` of the right shape | Add `default-deny`: `podSelector: {}`, both policy types and no rule. In `kube-system`, use the selector that the refusal names. If the cluster is stuck, delete the binding as the section above shows |
| `cell:verify` reports a bootstrap token Secret in `kube-system` | The host service did not delete the token when it created the cluster | Run `mise run hostsvc -- up --only <cluster>` |
| `harness:status` reports the encryption row, or a Secret read fails with a KMS error | `kmsd` is down | See [Runbook: encryption at rest](#runbook-encryption-at-rest) |
| After a node restart, outside names do not resolve | The node got new Docker DNS ports | Run `mise run harness:readdress -- --check`, then `mise run harness:readdress` when it reports a move |

## Encryption at rest

Each cluster with the component `admission` encrypts its Secrets in etcd with KMS v2 envelope encryption.
The Mac plays the cloud KMS. `kmsd` holds the key-encryption key (KEK) of each cluster in memory only.
Each KEK also lives in the secret manager, at the item that `POC_KMS_ITEM` names.
A `kms-plugin` static pod on each node forwards each wrap and unwrap of a DEK to `kmsd` over mTLS.
The plugin authenticates with the kubelet client certificate of its node, so no new credential reaches a node.
`rogue` has no KEK, and its Secrets stay plain.

The tasks are:

| Task | What it does |
| --- | --- |
| `mise run kms:serve -- start` | Starts `kmsd`. It reads each key of `build/kms/keys.env` through `POC_SECRET_READ_CMD` into a pipe. The arguments `stop`, `restart` and `status` also work |
| `mise run kms:create-kek -- --all` | Makes one KEK for each cluster with `admission`, and stores it through `POC_SECRET_WRITE_CMD`. The first run also makes the TLS key of `kmsd`. `--cluster <name>` makes one |
| `mise run kms:encrypt -- init --cluster <name>` | Binds the cluster in `kmsd`, starts the plugin, enables encryption in the API server and rewrites every Secret. It expects no plain value. `status` shows the plugin, the active `key_id` and the count of Secrets under each `key_id` |
| `mise run kms:rotate-kek -- --cluster <name>` | Makes a new KEK active, rewrites every Secret and retires the old KEK |
| `mise run kms:rotate-tls -- --all` | Rotates the TLS key of `kmsd`. A failure keeps the old key |
| `mise run kms:node-restart -- --cluster <name>` | Restarts the node container, waits for a Ready node, and runs `harness:readdress -- --check --advise` |

`harness:up` checks `kmsd` and the KEK of each cluster first. The host service then encrypts a new cluster when it creates it.
`mise run kmsd -- ctl status` talks to the control socket `build/kms/ctl.sock` directly.

### Mac restart and node restart

`kmsd` keeps no key on disk, so a Mac restart stops it.
After a Mac restart, start the key service before any step that creates or reads a cluster:

```sh
mise run kms:serve -- start
mise run hostsvc:serve -- start
```

The plugin needs no person after a node restart. It starts as a static pod and dials `kmsd`.
A node restart can move the Docker DNS ports of the node. When `kms:node-restart` advises `harness:readdress`, run that command.
When `management` moves or is created again, run `mise run kms:serve -- restart`, because the OTLP forward of `kmsd` targets the collector of `management`.

### While kmsd is down

An API server that runs reads Secrets from its cache.
Writes of Secrets fail after about three minutes, with an InternalError that names an expired `encryptedDEKSource`.
An API server that restarts cannot read Secrets until `kmsd` returns, and its `/livez` stays OK.
`kmsd` loses no data. After `kms:serve -- start`, reads and writes work again within seconds.
The alert `poc-kms-unhealthy` fires when `kmsd` no longer answers for a cluster.

### A lost KEK

A KEK lives in the secret manager and in the memory of `kmsd`.
When the secret manager loses the item and `kmsd` stops, no tool can unwrap the DEKs, and the Secrets of that cluster stay unreadable.
Recreate the cluster, as [Rebuild one cluster](#rebuild-one-cluster) describes.
A rebuilt cluster reuses the KEK of its name when the item still exists.

### Runbook: encryption at rest

| Symptom | Fix |
| --- | --- |
| `kmsd does not run, or its control socket does not answer` | Run `mise run kms:serve -- start` |
| `kmsd holds no KEK for <cluster>` | Run `mise run kms:create-kek -- --all` |
| `harness:status` reports that encryption did not start for a cluster | Run `mise run kms:encrypt -- init --cluster <cluster>` |
| `kmsd` runs but sends no telemetry | Run `mise run kms:serve -- restart` after `management` exists |
| A KEK rotation stopped half way | Run `mise run kms:rotate-kek -- --cluster <cluster>` again. It finishes the old key first |
| A rotation of the TLS key stopped | Run `mise run kms:rotate-tls -- --all` again. It finishes the earlier rotation |

### Gate of M12

`mise run gate:m12` runs the end-to-end tests of this section and of [Least privilege](#least-privilege). Build the images first with `mise run images`.
It needs `POC_APPROVER` in `.envrc.local`, and it exits with status 3 without it.
It runs the repair checks of M6 to M12, the image check of M8 and the status of `kmsd`. Then it runs the tests whose names start with `TestM12`.
Afterwards it scans the logs for a token.
`TestM12KekRotation` runs only with `GATE_M12_ROTATE=1`, because each rotation writes a new item to the secret manager. The flag adds 5 minutes to the budget and 10 minutes to the timeout.
`GATE_M12_BUDGET_MINUTES` is 25, and `GATE_M12_TEST_TIMEOUT_MINUTES` is 50. The budget is 1.5 times the slower of two clean runs, rounded up to 5 minutes.
A Go timeout skips every cleanup, so run `gate:m12:repair` after a timeout.

The gate makes these checks:

- `TestM12PodAsCelld` shows that RBAC still lets `istiod` and the Argo CD controller create a Deployment in `cell-identity-system`, and that admission refuses it. A probe pod with a granted Role fails too.
- `TestM12TokenPaths` refuses a token request, a legacy token Secret, exec, port forward, an ephemeral container and `nodes/proxy`. A pod still gets its own token, and the kubelet still gets tokens.
- `TestM12ControllerRole` checks that the controller role lacks the removed verbs and cannot impersonate the harness. `TestM12SystemPods` restarts CoreDNS, `istio-cni-node`, the local-path provisioner and the `kms-plugin` mirror pod.
- `TestM12PolicyMatrix` runs each policy against server dry runs of its allowed and refused objects.
- `TestM12PlatformSetRefused` signs platform sets with a new ClusterRoleBinding, a changed binding, a new webhook and a webhook with a `url`. It also signs a wide ClusterRole and a namespace with no `default-deny`. Each set fails, and a moved tag fails at the AppProject.
- `TestM12SecretsEncrypted` reads `spire-upstream` from etcd and expects the prefix `k8s:enc:kms:v2:poc-kms:`. Each cluster holds no plain Secret, and no node holds a KEK.
- `TestM12KmsdOutage` stops `kmsd` and checks reads, the first refused write, a restart of the API server and the recovery.
- `TestM12KekRotation` rotates the KEK of `dev-cell-2` and checks that a canary Secret moves to the new `key_id` and no pod restarts.
- `TestM12StoreScope` checks that the store token of `dev-cp` reads only the items of `dev-cp`. It skips until the owner splits the vault.

The measured values of the live runs on 2026-12-09:

- Two clean runs of `gate:m12` at `81cbfd2` took 16 minutes 40 seconds each, and the tests took 976 seconds each. Each run had 1550 passes and one skip, `TestM12StoreScope`.
- The run with `GATE_M12_ROTATE=1` took 60 seconds, and its tests took 35 seconds. It had 5 passes.
- The fast tier passed in 20525 seconds. The tests of each gate took these seconds: `m1` 105, `m2` 429, `m3` 2850, `m4` 979, `m5` 3129, `m6` 1012, `m6:provision` 2323, `m7` 727, `m8` 4046, `m10` 2348, `m12` 999 and `m15` 1298.

- The first refused Secret write of `dev-cell-2` came 2 minutes 42 seconds after `kmsd` stopped. Reads worked for the whole 5-minute test window.
- An API server that restarted with `kmsd` down kept `/livez` OK and refused Secret reads. A read worked 2 seconds after `kmsd` started.
- The KEK rotation of `dev-cell-2` took 28 seconds. The canary Secret was under the new `key_id` 26 seconds after the start.
- The tests of identity, tokens, the controller role, system pods and the policy matrix took 374 seconds together. The tests of encryption, the `kmsd` outage and platform sets took 590 seconds.

`mise run gate:m12:repair` starts `kmsd` when a test stopped it and finishes the rotation of each cluster that still has an old KEK to retire.
It builds the images with no overlay and rolls the cells, and it deletes the Roles and bindings that a test made.
It applies `admission` with Deny again in each cluster that a test switched to Warn.
It publishes the hydrated set of each cluster with a probe set, deletes the namespaces `m12-*` and waits for `harness:status`.
`mise run gate:m12:repair -- --check` only reports, and it fails with the repair command when it finds a trace.
`mise run poc:gate -- fast` runs `gate:m12` after `gate:m10`, and before `gate:m15` and `gate:m13`.

## SPIRE high availability

With M13, attestation in `dev-cp` continues when one SPIRE server stops, and the SPIRE servers limit the attestations of each source.
`dev-cp` runs two SPIRE servers, `spire-server-0` and `spire-server-1`, in StatefulSet `spire-server`.
Both servers share one PostgreSQL 18 datastore, `spire-datastore-0` in `spire-system`.
Both chain to the same offline root, and each server signs through its own intermediate CA.
An agent dials Service `spire-server`, and opens a new connection after each SVID rotation. So each agent can reach either server.
`cells/dev-cp.env` sets `SPIRE_SERVER_REPLICAS=2` and `SPIRE_DATASTORE=postgres`.
The default is one server on SQLite, and `management` keeps that default.

Each server pod of `dev-cp` holds these containers:

| Container | What it does |
| --- | --- |
| `install-plugin` (init) | Copies the `cluster_jwt` plugin binary into the plugin volume |
| `stage` (init) | Copies the pair of its own ordinal and the root into a memory volume. The pair is `intermediate-key-<n>` and `intermediate-cert-<n>` of Secret `spire-upstream`. It also writes the datastore password as a `pgpass` file with mode 0600 |
| `spire-server` | Binds `127.0.0.1:8081`, and trusts a PROXY header only from `127.0.0.1/32`. It reads the staged intermediate and `pgpass`, and never mounts the pair of the other server |
| `attest-gate` | Listens on port 8082. Service `spire-server` and node port 30081 target it. It sends each connection to the loopback with a PROXY v2 header that carries the source address |
| `spire-controller-manager` | Writes the registration entries. It runs in both pods with no leader election, because its static mode refuses leader election |
| `agent-ban` | Bans the agents of a revoked cell. Each ban writes to the shared datastore, so both pods report the same agent count |

The datastore is StatefulSet `spire-datastore`, with the image `postgres:18.7-alpine3.23` by digest and a 1Gi volume.
Service `spire-datastore` serves TCP 5432. The database and the role are both named `spire`, and the role signs in with SCRAM.
Only the server pods reach the datastore (flow N55), and the datastore pod has no egress. The connection has no TLS.
ExternalSecret `spire-datastore` takes the password from the Password generator `spire-datastore`, 32 letters and digits, at its first sync.
It uses `refreshPolicy: CreatedOnce` and `creationPolicy: Orphan`, so it does not restore an old password after a rotation.
`spire:rotate-datastore-password` reads the old password into memory on the Mac, and makes the new one there. The values move only through pipes, and no step writes them to disk or prints them.
`vendor/README.md` records the review of the PostgreSQL image.

The liveness probe of each server allows a datastore outage of 360 seconds. The readiness probe keeps the full health check, so a server without its datastore leaves the endpoints of the Service.
While the datastore is down, no agent renews.

### The attest gate and the limits

Each attest gate has these limits for each source address:

| Limit | Value |
| --- | --- |
| Open connections of one source | 16 (`--source-conns`) |
| New connections of one source | 5 each second, with a burst of 20 (`--source-rate`, `--source-burst`) |
| Open connections of all sources | 256 (`--max-conns`). At this cap, the gate waits for a free slot |
| Time to the first byte, which starts a TLS handshake | 5 seconds (`--first-record`) |

The gate logs `connection refused` with the reason and the source, at most one line for each reason in 10 seconds.
TLS hides the result of an attestation from the gate. Because of this, the `cluster_jwt` plugin counts failed attestations itself.
It refuses a source over its limit in its first step, before it reads the payload, sends a challenge or checks a token.
The plugin settings in `server.conf` are:

| Key | Value | What it does |
| --- | --- | --- |
| `per_source_failures` | 10 | The failure tokens of one source on each server |
| `per_source_refill` | `6s` | The source regains one token in each period, so an empty source is full again after 60 seconds |
| `per_source_inflight` | 2 | The challenges in flight for one source on each server |
| `require_source` | `true` | Refuses an attestation with no source address or with a loopback address |
| `limits_file` | `/run/spire/data/cluster_jwt-limits.json` | The failure tokens of each source below a full bucket. A restart loads them. A file that the plugin cannot read is ignored with the warning `limits_file_invalid`, and every source starts with a full bucket |
| `max_sources` | 4096 | The most sources that the plugin holds in memory and in the file |
| `per_cell_inflight`, `per_cell_rate`, `per_cell_burst` | 4, 1.0 and 5 | The share of each server of 8 in flight, 2 each second and a burst of 10 for each cell |

The render divides each per-cell budget by `SPIRE_SERVER_REPLICAS`. While one server is down, each cell has half its budget.
Each refusal that a source causes takes one token, unknown cell names included.
A source that ends its stream after the challenge also pays one token. A rolling restart of agents costs each source at most `per_source_inflight` (2) tokens.
A stream that ends before the payload, or a challenge that the server cannot send, takes no token.
These reasons take no token: `not_configured`, `source_missing`, `source_limited`, `source_busy`, `too_many_pending`, `rate_limited` and `internal`. A success takes none.
The lines `attested` and `attestation refused` carry the field `source_ip`.
The plugin logs one `source_limited` line for each source in 5 minutes, and `limits loaded` with the count of sources at start.
In kind, every pod of a cell reaches `dev-cp` with the node address of its cell, so a source is a cell.
A flood from a pod inside a cell stops every agent of that cell from attesting while it runs. Agents that already run lose their renewals too, because each renewal opens a new connection from the same node address.
SPIRE's own limit for each address stays disabled, because it makes a client wait and refuses nothing.

The SPIRE servers, the gate and the plugin send three new series:

- `attestgate.connections.open` counts the open connections of each gate.
- `attestgate.refusals` counts the connections that each gate refused, by reason.
- `cluster_jwt.sources.limited` reports the sources with no failure tokens on each server.

`cluster_jwt.attestations` gets the reasons `source_missing`, `source_busy` and `source_limited`.
The containers `spire-server`, `agent-ban` and `attest-gate` set `service.instance.id` to the pod name, so the two servers write separate series.

### Rotate the keys of the SPIRE servers

| Credential | Rotate | Break glass |
| --- | --- | --- |
| The intermediate CA of each server, in the secret manager | `CELL=dev-cp mise run pki:rotate-intermediate -- --server <n>` rotates one server. `-- --all`, the default, rotates each server | The same command. The other server serves during the restart |
| The datastore password, in the cluster only | `mise run spire:rotate-datastore-password` | The same command |

Only the owner runs `pki:rotate-intermediate`, because it reads the root CA key.
For each chosen ordinal, it signs a new intermediate and writes it to `dev-cp/spire-server-<n>/intermediate-key` and `intermediate-cert`.
It then runs `secrets:connect`, and waits until Secret `spire-upstream` holds each new certificate in `intermediate-cert-<n>`.
It restarts the chosen server pods one at a time, and each pod is Ready before the next one stops.
After each restart, it checks that the active authority of that pod chains to its new intermediate.
Last, it restarts the harness Deployments, so that each agent attests again.
[Keys](#keys) describes the markers and the settings.

`spire:rotate-datastore-password` makes a new password in memory and sets it with `ALTER ROLE` through `psql` over the local socket.
It then patches Secret `spire-datastore` through the standard input of `kubectl patch`.
Next, it restarts the servers one at a time with no wait after the patch, so that each new pod stages the new password.
SPIRE closes idle datastore connections after 30 seconds, so a server that waits would lose its pool.
Last, it checks over TCP that the new password signs in and that the old one fails.
No password reaches an argument list, a file, a log line or the output.
The task writes `build/gate/m13-rotation` before it changes the role, and removes it at the end.
A run that stops after the change keeps the file. Run the same command again to finish it.
`spire:rotate-datastore-password -- --check` changes nothing and reports the state.
When the cluster loses Secret `spire-datastore` and the generator cannot run, `spire:rotate-datastore-password -- --init` makes a new Secret.
Then run `mise run spire:rotate-datastore-password` again.

### Move a live harness to two servers

A harness from before M13 runs one SPIRE server on SQLite, and Secret `spire-upstream` has no pair for each ordinal.
The render needs the pairs first, so the move runs `pki:rotate-intermediate -- --all` twice:

1. Run `CELL=dev-cp mise run pki:rotate-intermediate -- --all`. It writes the pair of each ordinal and stops at its Secret check, because the live ExternalSecret reads no pair of an ordinal yet. The marker stays. The task exits with an error that names `secrets:connect`. Do not follow that advice. Go to step 2.
2. Run `CELL=dev-cp mise run cell:up`. It renders the new ExternalSecret, the datastore and both servers.
3. Run `CELL=dev-cp mise run pki:rotate-intermediate -- --all` again. It signs new pairs, finishes on both live servers and removes the marker.
4. Run `CELL=<cell> mise run cell:up` for each cell. Then run `mise run hostsvc:serve -- restart`.
5. Run `CELL=dev-cp mise run cell:up` again, so that the admit lists of `dev-cp` match the cell nodes.
6. Run `CELL=management mise run cell:up`. `management` takes the new images and a new `peer-root`, because the new server CAs change the live roots of `dev-cp`.
7. Run `mise run harness:status`.

No data moves from SQLite, so every agent attests again once.
The old pair `dev-cp/spire-server/intermediate-key` and `intermediate-cert` stays in the secret manager for the owner to delete.
The move of 2026-12-12 took these times. Step 1 took 176 seconds, and step 3 took 154 seconds.
The first `cell:up` of `dev-cp` took 208 seconds, the cells 109 and 115 seconds, and the restart of the host service 62 seconds.
The second `cell:up` of `dev-cp` took 60 seconds, and the `cell:up` of `management` 189 seconds.
The last agent attested 9 minutes 16 seconds after the datastore started, and no agent restarted.

### Runbook: SPIRE high availability

The attest gate logs these reasons with `connection refused`:

| Reason | Cause | Fix |
| --- | --- | --- |
| `source_conns` | The source holds 16 open connections at this gate | Read the field `source`. A flood from that node address is the usual cause. Stop the pod that floods |
| `source_rate` | The source opened new connections faster than 5 each second, past the burst of 20 | As for `source_conns`. The agents of one cell opened at most 2 in one second at 1m (measured 2026-12-12) |
| `not_tls` | The first byte of the connection does not start a TLS handshake | A client that is not a SPIRE agent, for example a scan. The gate closes it, and SPIRE logs nothing |
| `slow_start` | The connection sent no byte within 5 seconds | A silent client. The gate closes it |
| `upstream` | The gate could not dial the server on the loopback | The `spire-server` container of that pod is down or restarts. Read its log. Run `CELL=dev-cp mise run cell:verify` |

The `cluster_jwt` plugin logs these reasons with `attestation refused`:

| Reason | Cause | Fix |
| --- | --- | --- |
| `source_missing` | The attestation came with no source address, or with a loopback address | A path skips the gate, or SPIRE did not trust the PROXY header. Run `CELL=dev-cp mise run cell:verify`, which runs `check_attest_gate`. Then run `CELL=dev-cp mise run cell:up` |
| `source_busy` | The source holds 2 challenges in flight on this server | Another attestation from the same node address waits for its challenge. The agent retries. Under a flood, the flood source gets this reason |
| `source_limited` | The source has no failure tokens on this server | Find the pod that fails behind that node address. Stop it. The source refills one token each 6 seconds, so it is full after 60 seconds. A restart keeps the limit |
| `too_many_pending` | The cell holds 4 challenges in flight on this server | Many new agents of one cell attest at once. The agents retry |

| Symptom | Cause | Fix |
| --- | --- | --- |
| The rule `poc-spire-server-down` fires, or `spire.servers` of `harness:status` shows fewer Ready servers than `want` | A server pod is down. The agents renew through the other server. The rule also fires when one restart takes more than about 2 minutes, and when the collector of `dev-cp` no longer scrapes the servers | Read `mise x -- kubectl --context kind-dev-cp -n spire-system describe pod spire-server-<n>`. Run `CELL=dev-cp mise run cell:verify`. When both servers are Ready, check the collector with `mise run obs:uplink-status dev-cp` |
| Neither server is Ready, `spire.datastore` of `harness:status` is `false`, and no agent renews | `spire-datastore-0` is down | It restarts by itself. The servers were Ready 5 seconds after the datastore on 2026-12-12. After 360 seconds the server liveness probe restarts the servers. Read `mise x -- kubectl --context kind-dev-cp -n spire-system describe pod spire-datastore-0` |
| `cell:verify` reports that a password rotation of the datastore did not finish | A run of `spire:rotate-datastore-password` stopped after it changed the role | Run `mise run spire:rotate-datastore-password` |
| `spire.servers` of `harness:status` shows 0 Ready, and `spire:rotate-datastore-password -- --check` shows `secretSignsIn: false` | Secret `spire-datastore` holds a password that the role `spire` does not hold, for example after `--init` | Run `mise run spire:rotate-datastore-password`. It sets a new password on the role and the Secret, and restarts the servers |
| The rule `poc-source-limited` fires | A source had no failure tokens for 5 minutes | Read the `source_limited` lines of the plugin for the `source_ip`. Stop the pod that fails behind that node address |
| The rule `poc-attest-gate-refusals` fires | The gates refused more than 50 connections in 5 minutes | Read the panel "Gate refusals by reason" and the `connection refused` lines of `attest-gate` |
| `cell:verify` reports that the server config does not bind 127.0.0.1, or that Service `spire-server` does not target the port `gate` | The live server skips the gate | Run `CELL=dev-cp mise run cell:up` |
| `cell:verify` reports that Secret `spire-upstream` holds no `intermediate-cert-<n>` | A server has no intermediate of its own | The owner runs `CELL=dev-cp mise run pki:rotate-intermediate -- --all` |

The object of `dev-cp` in `harness:status` has the field `spire`.
`servers` holds the Ready servers and the count of `SPIRE_SERVER_REPLICAS`, and `datastore` shows whether `spire-datastore-0` is Ready.
`gate` shows for each server pod whether its container `attest-gate` is Ready.
`limitedSources` holds, for each server, the count of sources with no failure tokens. It only reports.
The field `bans` holds the state of the container `agent-ban` of each pod.

### Gate of M13

`mise run gate:m13` runs the end-to-end tests of this section. Build the images first with `mise run images`.
It needs `POC_APPROVER` in `.envrc.local`, and it exits with status 3 without it.
It runs the repair checks of M6 to M13 and the image check of M8. Then it runs the tests whose names start with `TestM13`.
Afterwards it scans the logs for a token.
`GATE_M13_BUDGET_MINUTES` is 40, and `GATE_M13_TEST_TIMEOUT_MINUTES` is 80, as of 2026-12-12. The budget is 1.5 times the slower of two clean test runs, rounded up to 5 minutes.
`GATE_M13_FLOOD_BOUND_SECONDS` is 30, the bound for a new agent of the victim cell under the flood. In two runs on 2026-12-12, the victims attested in 0.1 to 0.9 seconds.
A Go timeout skips every cleanup, so run `gate:m13:repair` after a timeout.

The gate makes these checks:

1. `TestM13ServerStopped` stops `spire-server-1` with a graceful delete, then `spire-server-0` with no grace period. A cordon keeps each new pod Pending for 3 minutes. Each agent of both cells and of `dev-cp` renews through the other server with no restart. A probe attests under the intermediate of the other server.
2. `TestM13FloodBound` floods the servers for 6 minutes from an unregistered pod in `dev-cell-2`. Three new agents of `dev-cell-1` attest within the flood bound, and the flood source gets `source_busy` and `source_limited`.
3. `TestM13FailureLimit` drains the failure tokens of the `dev-cell-2` source on both servers. Each server then refuses with `source_limited` before a nonce, a probe of `dev-cell-1` still attests, and the source refills.
4. `TestM13LimitsSurviveRestart` keeps the source drained and restarts each server with `cell:restart`. Each restarted server loads the limits file, and refuses the source after fewer charged refusals than a full bucket.
5. `TestM13GateRefusals` sends `GET`, a silent connection and a burst to node port 30081. The gates log `not_tls`, `slow_start` and `source_rate`, and SPIRE logs nothing.
6. `TestM13ClusterIPSource` attests from a pod in `dev-cp` through the ClusterIP, and the plugin logs the pod address as the source.
7. `TestM13DatastoreRestart` deletes `spire-datastore-0` under probe load. Both servers are Ready again within 2 minutes, no agent restarts, and a probe attests within 60 seconds.
8. `TestM13DatastorePasswordRotation` runs `spire:rotate-datastore-password` under probe load. The old password fails, no agent restarts, and the test records the failed probe attempts.

The measured values of the live runs on 2026-12-12:

- With one server stopped, the longest agent gap was 31 to 33 seconds in two runs, against a bound of 40 seconds. In each 3-minute window, 89 to 90 probes attested under the other intermediate, with no failure and no agent restart. Both servers served again 4 to 10 seconds after the uncordon.
- Under the flood, the victims attested in 0.5, 0.7 and 0.9 seconds. The flood made 3698 attempts in 360 seconds. Most refusals were `source_limited` (3006) and `source_busy` (450), and none was `too_many_pending`.
- No agent of `dev-cell-2` attested in the 6 minutes of the flood, and three of them restarted 3 to 5 times. The flood pod shared their node address, so a flood inside a cell stops the agents of that cell from attesting.
- The rule `poc-attest-gate-refusals` fired 47 seconds after the flood started, and `poc-source-limited` after 5 minutes 48 seconds.
- Each server refused with `source_limited` after 10 charged refusals, with an empty `kid`. A probe of `dev-cell-1` attested during the limit. A good probe of `dev-cell-2` attested 5.9 seconds after the last failure.
- After a restart, each server refused the drained source after 0 or 1 charged tries, from the persisted bucket. Each restart of a server took about 5 seconds.
- After a restart of the datastore, it was Ready after 5 seconds, and both servers 5 seconds later. The longest agent gap was 30 seconds, with no agent restart. A probe attested 0.3 seconds after the datastore was Ready.
- A rotation of the datastore password took 11 seconds, and 0 of 5 probe attempts failed.

`mise run gate:m13:repair` uncordons each node of `build/gate/m13-cordon` and waits until each SPIRE server is Ready.
It finishes a password rotation that `build/gate/m13-rotation` records.
It deletes the NetworkPolicy `spire-system/m13-clusterip-source`, the namespaces `m13-*` and the probe Jobs, policies and agents of `build/gate/m13-probes`.
Then it waits 70 seconds, so that each drained source refills, and it waits for `harness:status`.
`mise run gate:m13:repair -- --check` only reports, and it fails with the repair command when it finds a trace.
`mise run poc:gate -- fast` runs `gate:m13` last, after `gate:m15`.

## Refused keys, signing key rotation and lost state

### Fix unknown_kid

A new `celld` pod can fail with `unknown_kid` after the API server of its cell gets a new service account key.
The record of the cell then lists only the old keys. `mgmtd` finds the new key on one of these events:

- The SPIRE server refuses a token with `unknown_kid` for a cell that has a record. Its plugin writes a hint into ConfigMap `spire-system/attest-hints`, `envd` carries the hint to `mgmtd`, and `mgmtd` checks the keys of the cell at once. The plugin writes at most one hint for each cell in 60 seconds.
- The cell gateway refuses a hello of `celld` with `unknown_kid`, or `mgmtd` refuses a report with `unknown_kid`. Each one also queues one key check for the cell.
- A new `celld` pod binds with a token from the new key. This happens when a `celld` pod starts in that cell, for example after `CELL=<cell> mise run cell:restart`.
- The periodic key check runs. It runs every 15 minutes for each cell.
- An operator runs a key check.

In the measured runs of 2026-11-14 UTC, `mgmtd` checked the keys 3 to 8 seconds after the first refusal.
The SPIRE server issued a new pod 40 to 112 seconds after it.
Four test runs gave 74, 40, 87 and 79 seconds, and the full `gate:m5` run gave 112 seconds.
Most of that time is the kubelet update of the ConfigMap that the SPIRE server mounts.
If a pod is still refused after 5 minutes, check these in order:

1. `mise run mgmt -- status` shows a `hintAt` and a `lastHintCheck` for the cell. A cell with no `hintAt` got no hint.
2. ConfigMap `spire-system/attest-hints` exists in `dev-cp`. `CELL=dev-cp mise run cell:verify` checks it. `CELL=dev-cp mise run cell:up` makes `envd` create it again.
3. The SPIRE server log shows `hints_configmap_missing` or a failed patch. The Role `spire-server-hints` lets the server read and patch only that ConfigMap.

To check at once, run `mise run mgmt -- keycheck --cell <cell>`.
The answer `keys_updated` means `mgmtd` signed a new record with both key IDs.
`envd` then writes the record, and the SPIRE server reloads it 50 to 60 seconds later in the measured runs.
The answer `rate_limited` means the last check or key update is less than 60 seconds old. Run the command again after 61 seconds.
The answer `keys_held` means the cluster has more than two new keys. `mgmtd` keeps the record until a `platform` approver signs the key-change statement that `mise run mgmt -- keys held` shows. Run `mise run approve -- keys --cell <cell>` to show the held keys and sign. A held set expires after 1 hour.
Other answers are `unchanged`, `not_bound`, `issuer_unavailable`, `issuer_untrusted` and `keys_untrusted`.
`mise run mgmt -- status` shows the key IDs and the last check of each cell.

### Rotate the signing key of mgmtd

Run `mise run mgmt -- rotate-signing-key` to replace the key that `mgmtd` signs with.
The command has two forms. It uses the form with key sets when `mgmtd` holds a `mgmt-keys` set. Otherwise it uses the form with cell passes.
[Key sets and recovery](#key-sets-and-recovery) describes the sets.

#### With a held mgmt-keys set

The cells take the new key through the `mgmt-keys` set, so no cell render runs and no `celld` pod restarts.
A planned rotation needs the current key and two platform approvers.
Name the approvers with `--approvers a,b` or `POC_ROTATE_APPROVERS` in `.envrc.local`. `--yes` skips the question on the terminal.
The steps run in this order:

1. `stage` makes the next key, publishes it as `next.pub`, and proposes a planned set that holds the old and the new key. The task syncs the host service and the cell controller. Then each of the two approvers signs the set with `mise run keysets -- approve --as <id>`, and `mgmtd` adopts it. Before it asks for a signature, the task checks that the set holds exactly the old and the new key.
2. `acks` waits until each cell acknowledges that set, because `mgmtd` refuses the commit before that.
3. `commit` makes the staged key the signing key. It signs everything at the next counter of the same epoch. It proposes a retire set with the new key alone. The new key signs that set. The task publishes the key and syncs the host service.
4. `planes` renders the new key into envd, the cell controller, the cell gateway and the link components.
5. `retire` lets the two approvers sign the retire set. The task waits until each cell acknowledges it. The old key then signs nothing that a cell accepts.

After the acknowledgements, the step `retire` publishes the signed sets again under the new key.
It does this for `dev-cp` and for each cell with a bundle role whose bundle state has source `signed`. For each of them it runs `CELL=<cell> mise run cell:hydrate` and then `mise run bundle -- publish --target <cell> --wait`.
The commit leaves each done set with the attestation of the old key. Only an open set holds an attestation of the new key. So `bundle -- cosign` and the signed-root check of `harness:status` fail until the publish.
The publish waits for `celld`, so it follows the acknowledgements.
The publish deploys the current render of your checkout. A cell set needs `POC_APPROVER`, and the task checks it before the first step.
The task skips a cluster with source `bootstrap` and a cluster with no bundle state. It also skips a cluster whose state is healthy with the current key. A rerun of `--step retire` is safe.
If a publish fails, the task stops and names that rerun. `gate:m11:repair` runs it again for a planned rotation. That run also republishes a set that another gate left rolled back.

With `--emergency` and a held set, `mgmtd` stages a new key and proposes the quorum set that holds it alone.
Three recovery signers (`POC_RECOVERY_SIGNERS`) sign exactly the payload that the task checked, each in its own pipe. `mgmtd` switches the key when it adopts the set.
The task proceeds when the quorum set is adopted. A cell in an island applies the set before its first claim when it reconnects.
The steps are `emergency`, `quorum`, `publish`, `hostsvc-sync-new` and the planes.
An answer with no `spec.pub` means that the set waits for signatures. It is not a failure.
A plane that signs nothing reports `signing_key_not_in_set`, and the task stops and names `mise run mgmt:resume`.
After an emergency rotation, the output has a field `republish`. It lists one `bundle -- publish --target <cell> --wait` for `dev-cp` and for each live cell, because the removed key signed the roots of the cells. `bundle -- verify` refuses such a root until the owner reviews the cell and publishes.
`--step stage|commit|planes|retire` runs one step. `--step cells` is refused while a set is held. The step `retire` includes the signatures and the publish of the signed sets. The step `planes` publishes nothing.
A bare `mise run mgmt -- rotate-key` is refused with `keyset_held` while `mgmtd` holds a `mgmt-keys` set.

Measured on 2026-12-05, before the publish of the signed sets: a planned rotation took 5 minutes 18 seconds. The publish adds one hydrate and one wait for each signed cluster. The removal of the key by the quorum with `dev-cell-2` in an island took 4 minutes 10 seconds.
The rotation of 2026-11-15 with cell passes took 9 minutes 13 seconds.

#### With no mgmt-keys set

The cells trust both keys while they roll, so an operation that `mgmtd` signed under either key still applies.
The command runs these steps in order:

1. It stages a next key with `rotate-key --stage`. `mgmtd` publishes the public half as key `next.pub` in ConfigMap `mgmt-signing-pub`. The signing key does not change.
2. It waits until ConfigMap `mgmt-signing-pub` holds `next.pub`. Then it runs `hostsvc:serve -- sync`, so the host service trusts the staged key. It also runs `CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up`, so the cell controller trusts it.
3. It runs `cell:up` for each live cell. A live cell is a cluster with the `cell-identity` set whose kind cluster exists. A cell that does not exist gets no pass, and its next `cell:up` pins the live key. ConfigMap `mgmt-op-key` then holds the live key and the staged key, and each `celld` pod restarts with both.
4. It commits with `rotate-key --commit`. `mgmtd` signs the spec, every record and every open operation at the next counter of the same epoch. Then it publishes the new key as `spec.pub`.
5. It waits until ConfigMap `mgmt-signing-pub` holds the new key. Then it runs `hostsvc:serve -- sync`, so the host service trusts the new key alone.
6. It renders the new key into `envd` and into the cell controller with `HARNESS_ONLY`, so that a step that `mgmtd` signed again reaches the host service soon. Then it runs `cell:up` for `dev-cp`, which renders the new key into the cell gateway and the SPIRE server. Then it runs `cell:link` for `management`.
7. It runs `cell:up` for each live cell again. `mgmt-op-key` then holds the new key alone.
8. It waits until the rollout of `celld` has finished in each of those clusters. Then it runs `cell:verify` for `management` and for `dev-cp`.

The steps took 5 minutes 30 seconds in the measured run of 2026-11-15.
The stage took 1 second and the first cell pass 98 seconds. The commit took 1 second, the planes 129 seconds and the second cell pass 96 seconds.
The whole default run took 9 minutes 13 seconds, with the rollout wait and the two `cell:verify` runs.
The command prints one JSON line.
The line holds the SHA-256 fingerprints of the old and the new key, the epoch and the run time in seconds.
The line holds public key data only.
A failure prints the commands that remain, from the failed step on, as text on standard error and in the JSON error line.
Run them in the printed order.

Between the commit (step 4) and the second cell pass (step 7), `cell:verify` of each cell fails in the check `check_op_key_pinned`.
`mgmt-op-key` then holds the old `op.pub`, which is neither the live key nor a staged key.
This is a planned state. If a person repairs a cell in that window, run `CELL=<cell> mise run cell:up`, which is also the fix.
Do not rotate the signing key while a test runs that rotates a cell key. The servers of `cell-proxy` keep the last good registry from the commit until the link of step 6.

To run one step, use `mise run mgmt -- rotate-signing-key --step stage|cells|commit|planes`.
The step `stage` and the step `commit` include their wait and their sync. The step `stage` also renders the cell controller. The step `planes` renders `envd` and the cell controller, runs `CELL=dev-cp mise run cell:up` and `CELL=management mise run cell:link`, and runs no verify.
Every mode refuses to start while a step runs a stage, because a stage holds the lock of `dev-cp`, and the command cannot take it. The command also refuses when it cannot read the steps. Read them with `mise run hostsvc:serve -- steps`. Wait until the stage ends, or add `--force` to go on. With `--force`, each `cell:up` and `cell:link` of the run waits up to 900 seconds for the lock.
A stage runs for 10 to 45 minutes, so a wait of 900 seconds can end before the stage does, and then `envd-render` or a later command fails. The host service holds a step that `mgmtd` signed again for 10 minutes from its next stage boundary. Run the remaining commands within 10 minutes after the stage ends.
After `--emergency --force` across a stage boundary, for up to about 40 seconds the host service trusts the new key, and `mgmtd` has not yet pushed the new spec. A stage boundary in that time can end the step as `failed_final` with `signature_invalid`. Open the step again with `portal -- retry`.
Each `cell:up` pass takes the replica field of `celld` back, so a pass restores a `celld` that a test set to 0.

For an emergency, run `mise run mgmt -- rotate-signing-key --emergency`.
It makes a new key at once, runs `hostsvc:serve -- sync`, and skips the stage and the first cell pass. The sync removes `next.pub` from the host service, because the rotation discards a staged key. Until the sync, the host service refuses the new spec.
`cell:verify` of each cell also fails in `check_op_key_pinned` between the `--emergency` rotation and its cell pass. The same `cell:up` fixes it.
A bare `mise run mgmt -- rotate-key` and `rotate-key --emergency` discard a staged key. The file moves to `ed25519.next.key.stale-<unix>`, and `next.pub` leaves `mgmt-signing-pub`. Only `rotate-key --commit` promotes a staged key.
A cell that has not rolled yet refuses an operation of the new key as `signature_invalid`. The gateway holds that operation for 5 minutes and offers it again. The operation applies after the cell rolls.

Between the restart of the SPIRE server and the first write of `envd` under the new key, the plugin holds no records.
In that time a new pod cannot attest. Agents that already run still renew.
`mise run gate:m4:rotate` measures this time. It prints one `ATTESTATION_GAP_SECONDS` line for each SPIRE server pod that restarted, from the start and the log of that pod.
The rotation keeps the epoch and raises the counter by one. It clears the stored history, because the old key signed it, so `restore` has no older revision to serve.

### Check a bind

`celld` binds its cell to `mgmtd` through the bind listener of the cell gateway when it starts.
It repeats the bind until `mgmtd` holds a record.
Run `mise run mgmt -- status` to read the result. Each entry of `cells` shows `bound`, the issuer, the key IDs and `lastCheck`.
A cell that is not bound has no record, so its new pods cannot attest.
The refusal reasons of a bind are `cell_unknown`, `nonce_invalid`, `token_invalid`, `issuer_untrusted`, `issuer_unavailable`, `keys_untrusted`, `rate_limited` and `restore_active`.
The reason `issuer_untrusted` after a restart of the host service means that `mgmt-api` still holds the old pin. Run `mise run hostsvc:serve -- restart`.
The reason `issuer_unavailable` means that the host service did not answer. Run `mise run hostsvc:serve -- status`.
The reason `keys_untrusted` stays until a bind proves the new key. Run `CELL=<cell> mise run cell:restart`, because the new `celld` pod binds again.
The reason `restore_active` means that `mgmtd` serves an older revision. See "Serve an older revision".
`mise run harness:status` shows the same fields in its `management` object, and it names the next command for each case.
It compares the times of `mgmtd` with the clock of the Mac. After the Mac sleeps, a clock difference of more than 60 seconds can show a false "no report from envd".
In that case, run `mise run harness:status` again after one minute.

### Read a refusal of envd

`envd` refuses a spec that does not verify or that is older than the one it holds.
It logs `spec refused` with a reason, and it reports the refusal to `mgmtd`.
`mise run mgmt -- status` shows it as `lastRefusal`, with the reason, the revision and the time. A failed write shows as `storeError`.
Common reasons:

| Reason | Meaning | Next step |
| --- | --- | --- |
| `signature_invalid` | The spec does not verify under the key that `envd` pins | Render `dev-cp` again: `CELL=dev-cp mise run cell:up`. After a rotation, use `mise run mgmt -- rotate-signing-key` |
| `revision_old` | The spec is older than the revision that `envd` holds | Run `mise run mgmt -- status`. When `restoreActive` is true, run `mise run mgmt -- restore --revision latest`. When `stateBehindApplied` is true, see "Recover lost management state" |
| `spec_invalid` | The spec drops a cell that has a mark and is not retired, or retires a cell below its mark | Read `lastRefusal` and the log of `envd` in `dev-cp` |
| `store_failed`, `state_unverifiable` | `envd` cannot write or verify `cell-records` | Read the log of `envd` in `dev-cp` |

`envd` keeps its last good records after a refusal, so agents that run and new attestations continue.
`mise run harness:status` exits 1 when the refusal is newer than the last applied revision.

### Serve an older revision

`mise run mgmt -- restore --revision <counter>` makes `mgmtd` serve a stored revision of the current epoch.
`envd` refuses it with `revision_old` and keeps its newer records.
While `mgmtd` serves an older revision, `restoreActive` is true and each record change fails with `restore_active`.
Run `mise run mgmt -- restore --revision latest` to end it. `mise run gate:m4:repair` also does this.
A signing key rotation clears the stored history, so no older revision remains after it.

### Attestation gaps

In two gaps, new agents cannot attest. Agents that already run still renew their SVIDs in both.

- From the render of `dev-cp` until each cell binds, the SPIRE server holds no record of that cell. After the bind, `envd` writes the records, and the server reloads them.
  The measured span from the `envd` write to the log line `records reloaded` was 50 and 60 seconds.
  That span covers the kubelet sync of the ConfigMap volume and the reload that runs every 10 seconds.
- In a signing key rotation, the plugin holds no records between the server restart and the first new spec. The measured gaps were 71 and 91 seconds.

`attest-wait.sh` shows which stage of the first gap is slow. A `celld` pod that starts in a gap can restart its agent container until the record lands.

### Check the registry of a view

`mgmtd` publishes ConfigMap `cell-registry` into `central-view-system`, `observability-system` and `mesh-view-system`.
The object carries only the label `poc.internal/made-by=mgmtd`.
`mgmtd` writes it after each change of a record, and checks it again every minute.
Each view server loads the registry every 10 seconds, and refuses a registry that another key signed.
Each view bundle holds ConfigMap `registry-signer` with the key of `mgmtd`, and a Role that lets `mgmtd` write the registry.
After the apply, the link waits up to 60 seconds until the registry lists each cell, and only then does it prune.
If the wait fails, run `CELL=<cell> mise run cell:up` for the cell that the message names, so that its `celld` binds.
Then run `mise run mgmt -- status`, and read the log of `mgmtd-0`.
`cell:verify` of `management` fails when a registry differs from the output of `mise run mgmt -- records`.
A record change reaches the views without a link.

#### One-time step after an upgrade

A harness that ran a render of an older version holds `cell-registry` objects with the field manager `kubectl`.
On that harness, `cell:verify` of `management`, `harness:status` and `gate:m3` (`TestM3StatusHealthy`) fail.
Each failure says that `central-view-system` or `mesh-view-system` holds an object with another field manager.
Delete the three objects once:

```sh
for ns in central-view-system observability-system mesh-view-system; do
  mise x -- kubectl --context kind-management -n "$ns" delete configmap cell-registry
done
```

`mgmtd` creates them again within a minute, and the view servers keep their last good registry meanwhile.
A new harness never needs this step.

### Recover lost management state

`mgmtd` keeps its state and its signing key in two files on its data volume.
When the state file is absent or does not parse, `mgmtd` starts with a new state at epoch 1 and counter 1.
It also makes a new signing key.
In these two cases, run only the two commands that this section lists after the Job steps, and skip `reset-state`.
A file that does not parse moves to `state.json.corrupt-<unix time>` first.
A file that parses but fails validation stays in place. `mgmtd` does not start and logs `state_invalid`.
A state that fails validation needs the move of both files. The image has no shell, so one command does it:

```sh
mise run mgmt -- reset-state
```

The command runs these steps in order:

1. It scales `mgmtd` to 0 and waits until `mgmtd-0` stops.
2. It runs a one-shot Job with the `mgmtd` image.
   The Job renames `state.json` and `ed25519.key` on the volume to `<name>.reset-<unix time>`. It deletes nothing.
3. It deletes the Job and scales `mgmtd` to 1.
4. It waits until `mgmtd-0` is Ready.

The command prints one JSON line with the moved files and the next commands.
A failure in step 2, or an interrupt, scales `mgmtd` back to 1. The Job can move one file before it fails on the other, so the files can be partly moved.
If that happens, `mgmtd` starts with a new state and a new signing key. Run `mise run mgmt -- status` to check.
An invalid `MGMT_RESET_WAIT` prints one JSON error line.
Run the printed commands in this order:

```sh
mise run mgmt:resume
CELL=dev-cp HARNESS_ONLY=envd mise run cell:up
CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up
CELL=dev-cp mise run cell:up
CELL=dev-cell-1 mise run cell:up
CELL=dev-cell-2 mise run cell:up
CELL=management mise run cell:link
```

The full `cell:up` of `dev-cp` signs a bundle set.
`mgmtd` refuses that signature with `state_behind` while it is behind, so the resume and the two renders without a signature come first.
The command prints one `cell:up` for each cell that `dev-cp` lists in `SPIRE_AGENT_CELLS`.
Each cell holds the old signing key in ConfigMap `mgmt-op-key` until its `cell:up`, and until then `celld` refuses every new operation as `signature_invalid`.

The fresh state starts with a new signing key.
The `dev-cp` render pins that key. envd, `celld` and the host service refuse a spec at a higher epoch that has no recovery statement. envd and `celld` keep their marks across the new key. The plugin, the gateway and the views start new marks.
When key sets exist, `mgmtd` stays behind, because the cells and envd report marks above its empty state.
Run `mise run mgmt:resume` first.
The epoch calls need a report from envd, and envd reports before it pins the new key.
When a command stops with `state_behind`, run `mgmt:resume` and then that command a second time. [Back up and restore](#back-up-and-restore) describes the steps.
`dev-cp` then applies the records of the new key, and no rotation is needed.
Each cell binds again on its own, because `celld` repeats its bind until `mgmtd` holds a record.
In the drill, both cells bound again and `harness:status` passed.
Then run `CELL=management mise run cell:verify` and `CELL=dev-cp mise run cell:verify`.

When `mgmtd-0` is not Ready, a `dev-cp` render refuses a `mgmt-signing-pub` key that differs from the key that `dev-cp` pins.
The error prints the command that starts `mgmtd`.
To accept a deliberate change of the key, set `MGMT_KEY_ACCEPT_CHANGE=1` for that `cell:up`.

### Undo a reset

A `reset-state` leaves the old state and key on the volume as `state.json.reset-<unix time>` and `ed25519.key.reset-<unix time>`.
To put them back, run `mise run mgmt:restore-state -- --undo-reset <base64 public key>`.
The public key is the old key from `mise run mgmt -- pubkey` before the reset.
The Job finds the one key file with that public key, and refuses when none or several match.
It moves the live `state.json`, `ed25519.key` and `ed25519.next.key` to `<name>.replaced-<UTC time>`, and moves the reset files back.
It refuses when a target name exists, returns each moved file to its place when a rename fails, and deletes nothing.
Files named `ed25519.next.key.stale-<unix time>` stay as they are.
It also refuses when the reset state or its held `mgmt-keys` set does not name that key, and when a source is not a regular file.
After a stop between its renames, run the same command again: it continues when the live `state.json` already is the state of that key.
The old state is the state from before the reset, so the undo needs no `mgmt:resume`.
After the undo, run `CELL=dev-cp HARNESS_ONLY=envd mise run cell:up` when envd pins the new key.
Run the full `CELL=dev-cp mise run cell:up` when the gateway pins the new key.

### Recover lost envd state

envd keeps its held recovery set and its epoch floor in ConfigMap `spire-system/cell-records` of `dev-cp`.
After a loss of that ConfigMap, envd starts from its pins.
The genesis pin is the version 1.1 recovery set. It reaches the current set only through every link in between.
When a link is missing, for example after a fifth recovery change, envd refuses every spec.
The log shows `keyset_refused`, and `mgmt -- status` shows `keyset_invalid` with the detail `previous`.
The relay then stops, and `mgmtd` refuses the epoch calls with `no_report_since_start`.

The render of envd also pins the current recovery set of management, as key `current.json` of ConfigMap `envd-system/recovery-pin`.
The render stops unless the keys of that set equal `build/recovery/keys.env`.
envd starts from the current set when its store is empty, and when its held set does not chain to the records.
It logs `recovery_current_used` when it does.
It uses the current set only when three keys of the set signed it and its version is above the held set.
The current set never lowers a set that envd holds.

To repair envd, render it again:

```sh
CELL=dev-cp HARNESS_ONLY=envd mise run cell:up
```

The pod template holds a digest of both pins, so a new `current.json` restarts envd.
After the restart, `mise run mgmt -- status` shows `envd_keyset_version` at the held version of management, and the cells report again.

The current set gives envd its keys only. It does not raise the epoch floor.
The version epoch of the set is often 1, and it is not the epoch of the environment.
envd takes the first spec on trust when the spec has an epoch above the version epoch of the set.
envd refuses a spec with an epoch below the version epoch of the set.
Until envd accepts a spec, it can also take an older genuine spec that carries its own valid statement.
Each later spec then needs a statement for a higher epoch, as before.
A rotation of a recovery key that signed the held epoch statement can block the fallback.
The plane then sends no valid statement, and envd keeps the epoch floor of its stored state.
To leave that state, delete `spire-system/cell-records` and restart envd, so that the empty-store rule applies.
When the cells report, you can instead run a new quorum statement with `mise run epoch -- bump`.
The marks of the cells restart from the first spec that envd accepts.
When the render stops with `differs from ... keys.env`, run `mise run recovery:check-key` first.

## Central Argo CD view

The `management` cluster holds one read-only Argo CD UI for both cells, in `central-view-system`.
The link component `central-view` renders it in the link phase, after every other component.
Its render reads the live root and node address of `dev-cp`. It reads the signed record of each cell of `VIEW_CELLS` in `cells/management.env` from `mgmtd`.
Because of this, the cells and `dev-cp` must exist first.

The view has these parts:

- `argocd-server`, `argocd-repo-server` and `argocd-redis` from the full Argo CD install. The view runs no application controller.
- The Argo CD Agent principal, with `cell-proxy` and a SPIRE agent in the same pod.
  `cell-proxy` accepts SPIFFE mTLS on node port 31443 from the `dev-cp` node only.
  It admits only `spiffe://dev.env.poc.internal/cell/<cell>/argocd-agent` for a registered cell.
  It then calls the principal on `127.0.0.1:8443` with the header `x-cell-agent: <env>-<cell>`.
- One agent namespace `<env>-<cell>` for each cell, with a default deny.
- Job `viewkeys`, which makes the keys of the view inside the cluster. No Secret holds the key of the agent CA.

Run the link phase again after a change to a cell, to `dev-cp` or to `VIEW_CELLS`:

```sh
CELL=management mise run cell:link
```

Open the UI on `http://127.0.0.1:8090`. The anonymous user can read and cannot sync, change or delete:

```sh
mise run view:ui
```

The view is read-only, so a refresh in the UI fails with a permission error.
`argocd-server` may read the Applications of the agent namespaces and change none of them.

Each cell runs the harness component `argocd-agent` in the namespace `argocd`.
The agent runs in autonomous mode with `--namespace=argocd`, and sends the child Applications of `argocd` to the principal.
The root Application carries the label `argocd-agent.argoproj-labs.io/ignore-sync`, so the agent does not send it.
The principal stores the Applications in `<env>-<cell>`, and the project as `<env>-<cell>-cell` in `central-view-system`.
The `cell-proxy` sidecar of the agent dials the relay in `dev-cp` on node port 30443, and accepts only the principal ID `spiffe://mgmt.poc.internal/argocd/principal`.
It trusts that ID only through ConfigMap `mgmt-root`, a copy of the live root of `management`.
The agent reads the live objects of the bundle kinds for the view.
`argocd` holds a closed set of Secrets: `argocd-redis`, `argocd-secret` and `bundle-store`.
`argocd-redis` holds the Redis password of the cell, and `argocd-secret` holds the signing key while `cell:ui` runs. `bundle-store` holds no credential.
An admission policy denies every other Secret in `argocd`, and a second policy admits only Applications of the project `cell`.
The agent can list and watch these Secrets, because it does not start without that access, but it cannot get one, and it cannot create, change or delete an Application or a Secret.
The agent in autonomous mode never sends a Secret to the central view, and the resource proxy refuses a Secret read.
The network policies of `argocd` leave the agent pod out. The agent has its own policy: ingress only from the collector, on the metrics port, and egress only to the relay, the SPIRE server, the API server, Redis and the collector.
Only the repo server reaches the bundle store.

The relay in `dev-cp` is the bundle `relay-system` at wave 8.
Deployment `relay-view` passes node ports 30443 and 30445 to node ports 31443 and 31445 of `management`.
Deployment `relay-telemetry` passes node port 30444 to node port 31444.
The relay ends no TLS. It holds at most 256 connections, and 16 from one client address.
The NetworkPolicy admits the node addresses of the cells. Every pod of a cell that no policy limits reaches the relay through its node address, so cell-proxy, and not the network, decides who is a peer.

`cell:verify` of a cell checks the agent objects, its images, the `dev-cp` node address, ConfigMap `mgmt-root` and the stream to the principal.
After a rebuild of `dev-cp` or a new root of `management`, it prints `CELL=<cell> mise run cell:up`.
`cell:verify` of `dev-cp` checks that the relay routes and admit lists use the current node addresses of `management` and the cells. When it fails, run `CELL=dev-cp mise run cell:up`.

While `view:ui` runs, the page is open on the Mac loopback. Every pod on the VM, `rogue` included, can reach it through `host.docker.internal`.
The task prints a warning about this when it starts. Stop it with Ctrl-C when you are done.

Make new view keys and a new central Redis password with one command. The command restarts `argocd-redis`, `argocd-repo-server`, the principal and `argocd-server`, and prints one JSON line:

```sh
mise run view:rotate-keys
```

If the task stops before its end, run it again. It is safe to run again, and only one run may go at a time.

The client certificates of the view are valid for 180 days. `cell:verify` fails 30 days before they expire. Run `view:rotate-keys` then.
`viewkeys` keeps no CA key. When a certificate Secret is missing or does not match the CA, for example after a new cell in `VIEW_CELLS`, `cell:link` makes a new CA and new certificates, and starts the principal and `argocd-server` again.
`cell:verify` of `management` also compares the view listener address and ConfigMap `peer-root` with the live values of `dev-cp`. After a rebuild of `dev-cp`, it prints `CELL=management mise run cell:link`.
The principal and `argocd-server` read the view keys from the API at start, and they mount no copy.
A `cell:link` that stopped after `viewkeys` made new keys can leave both pods on the old certificates.
`cell:verify` of `management` compares the start time of each pod with the creation time of the newest view key Secret. When a pod is older, it prints `mise run view:rotate-keys`.

## Telemetry store

The `management` cluster holds one telemetry store in `observability-system`.
It is StatefulSet `lgtm`, the image `grafana/otel-lgtm` with Grafana, Prometheus, Loki and Tempo.
The bundle `observability-store` at wave 8 holds it, and `vendor/README.md` records its review.
The pod runs as user 10001 on a read-only root file system, and it has no route out.
Its data lives on a 10 GiB volume.

The store receives OTLP on port 4317 from two senders only. The pod listens on more ports (3100, 3200, 4040, 4318, and 9090, which also accepts remote write), and the NetworkPolicy admits no pod to any of them:

- The collector `otel-collector` in `management`. It deletes every form of the source attributes at every level that it reaches, then sets `k8s.cluster.name` and `platform.plane` to `management`, and exports to `lgtm`. The section "Collectors and uplinks" gives the details. Its NetworkPolicy admits only `COLLECTOR_SENDERS` of `cells/management.env`, so no other pod can forge the signals of a cell. The gateway sends its own telemetry straight to `lgtm`, and this collector drops each metric whose name, joined to its unit, maps to the alarm series. A sender can still forge that series through a form that the filter does not name.
- The telemetry gateway, the link component `telemetry-gateway`. It runs `cell-proxy` with the `otlp` backend and a SPIRE agent in one pod.
  It accepts SPIFFE mTLS on node port 31444 from the `dev-cp` node only, and its ID is `spiffe://mgmt.poc.internal/telemetry`.
  It admits `spiffe://dev.env.poc.internal/cell/<cell>/otel` for a registered cell, and `spiffe://dev.env.poc.internal/cp/otel`.
  It sets the source attributes of every resource again from the verified ID, and it counts each change in `cellproxy_gateway_attribute_overwrites_total`.
  The node port admits the address of the `dev-cp` node, so every pod of `dev-cp` with egress to the `management` node reaches it. The mTLS check of `cell-proxy` decides who may send.
  The pod opens its listener only after the first connection to the store is ready, and its probe covers that first connection only. A later outage leaves the pod Ready. The metric `cellproxy.gateway.upstream.failures` shows it, and `cell:verify` reads it.

Prometheus accepts samples up to 25 hours old, so a collector queue can drain after a long outage.
Each component keeps 48 hours of data. Prometheus also stops at 3 GB. The volume has a request of 10Gi, but `local-path` enforces no size, so `cell:verify` fails when `/data` of `lgtm-0` holds more than 8 GiB.
Prometheus keeps `platform.plane` and `platform.cell` as labels, and Loki makes the four source attributes index labels.

Grafana has no anonymous access. Its admin password comes from an External Secrets `Password` generator in the cluster, so no secret manager takes part.
Print it, and open Grafana on `http://127.0.0.1:3300`:

```sh
mise run obs:password | pbcopy
mise run obs:ui
```

`OBS_UI_PORT` sets another port. The task prints one JSON line and stops when the port is busy.
While `obs:ui` runs, every pod on the VM, `rogue` included, can reach Grafana through `host.docker.internal`.

Rotate the admin password with one command. It changes the password through the Grafana API, replaces Secret `grafana-admin`, and checks that the new password works and the old one gets 401.
It writes no file, and the new password never reaches the output:

```sh
mise run obs:rotate-password
```

The Secret keeps its value after a restart, because the generator runs only once. A new data volume makes Grafana read the Secret again for its first password.
The task changes the Secret with a merge patch and never uses `kubectl apply`, because a client-side apply copies the password into the annotation `last-applied-configuration`. The same patch removes that annotation. `cell:verify` fails when a Secret of `observability-system` has it.
If the Secret and Grafana differ after a failed rotation, the error line holds the command that sets Grafana to the password of the Secret. Print it with `scripts/obs-rotate-password.sh --restore-command`. `TestM3GrafanaRestoreCommand` runs it.
Grafana blocks the user `admin` for 5 minutes after 5 failed logins, and the block refuses the right password too. `cell:verify`, `obs:rotate-password` and the gate each make one or two failed logins on purpose. When a check shows HTTP 401 after several runs in a row, wait 5 minutes before you suspect a wrong password.

### Dashboards and alert rules

Grafana in `management` provisions eight dashboards and twenty-two alert rules from files.
The Go package `internal/dashboards` generates the files, and the bundle `observability-store` carries them into `lgtm-0`.
The dashboards sit in the folder `Cell identity PoC`. The alert rules sit in the folder `Cell identity PoC alerts`.
Each dashboard has a variable for the cluster, and most have a variable for the cell.
Sign in as described above. Then open `Dashboards` and the folder `Cell identity PoC`.

Each dashboard answers one question:

| Dashboard | Question |
| --- | --- |
| Cell health overview | Is each cell valid, connected and in step with its spec? It shows the SVID life left, the gateway streams, the outbox, islands and revoked cells. The table "Cells" has the columns "Approvers" and "Approvers lag" |
| Islands and revocation | Which layer lost its upstream, and how long ago? It also shows the collector queue of `dev-cp`, the overlay entries and the streams that a revoke closed |
| Argo CD and bundle sets | Does each cluster run the signed set? It shows the applications, the rollbacks of the last 48 hours, the sync time after a tag move, the store denials and the panel "Root tag restores" |
| SPIFFE and SPIRE | Does attestation work? It shows attestations and refusals by reason, the agents of each cell, the agent bans and the key checks. It also shows the expiry of each trust anchor. Four panels show the servers of `dev-cp` and their limits: "SPIRE servers up", "Sources over the failure limit", "Gate refusals by reason" and "Gate connections open" |
| Telemetry pipeline | Does each sender reach the store? It shows the exports that the gateway accepted, the source tags that it overwrote and the seconds since the last export |
| Mesh and Kiali | Does the mesh use mTLS and answer requests? It shows the request success, the Kiali tunnels and the shortest life of a proxy certificate |
| Work and provisioning steps | Does the work queue move? It shows the queue depth, the claims, the throttled reports, the open steps and the stages of the last provision |
| Refusals across the PoC | Which service refuses requests, and why? It shows the refusal counts by service, the panel "Approval refusals" and the latest refusal lines from Loki |

The stat "Cells valid" counts the cells that are valid and not revoked.
The panel "Rollbacks 48 h" covers 48 hours, because Prometheus keeps 48 hours.
A panel for the reach of a revoke waits for M14.
An event panel, for example a rollback count, can read 0 or stay empty until the first event.

The dashboards and rules read these series, which M15 added:

- `cluster_jwt.attestations` counts each attestation by cell, result and reason. The SPIRE plugin exports it over OTLP, so a restart of the SPIRE server loses the counts of its last export interval.
- `agentban.agents` counts the live agents of each cell.
- `trust.ca.not_after` and `celld.svid.lifetime` report the expiry of each CA and the lifetime of each SVID.
- `bundle.set.applied` and `bundle.sync.delay` report the applied set and the time that a cluster needs to sync after a tag move.
- `mgmtd.cell.state` reports each cell as valid or not valid, and as revoked or not.
- `cellctl.steps.open` and `cellctl.step.stage.duration` report the open steps and the time of each stage.

M10 added four more series:

- `bundle.approval.checks` counts the approval checks of the applier by outcome and refusal detail. The details include `floor`.
- `bundle.root.restores` counts the restores of the root guard by outcome.
- `celld.approvers.version` and `celld.approvers.refused` report the directory that a cell holds and the directory changes that it refused, by detail.
- `mgmtd.approvers.version` reports the current directory.

M13 added three more series. [SPIRE high availability](#spire-high-availability) describes them.
The panel "Agents per cell" takes the largest value of the two `agent-ban` containers, because each reports every cell.

A rollback that stops at the floor ends as `rolled_back` with the detail `floor`. It also fires the rule "Set not applied, or a rollback".

The export interval of the SPIRE server, `agent-ban`, `attest-gate`, the cell gateway and `mgmtd` is 15 seconds.
The collector adds the scrape job `istio-agent`. It reads the certificate expiry of each `istio-proxy` on port 15020.
The measured export of the `dev-cp` collector rose from about 11.0 MB per hour to about 12.1 MB per hour (measured 2026-11-26).
That is about 26 MB more in 24 hours, against a margin of about 123 MB.

The twenty-two alert rules evaluate every 30 seconds, and none sends a notification:

| Rule | Fires when | Severity |
| --- | --- | --- |
| SVID under a quarter of its lifetime | The SVID of a cell has under 25% of its lifetime left, for 5 minutes | warning |
| Island started | A layer has lost its upstream for more than 120 seconds | warning |
| Intermediate CA under 7 days | The intermediate CA of a trust domain expires in less than 7 days | critical |
| Attestation refusals over 10 in 5 minutes | The control plane refused more than 10 attestations of one cell in 5 minutes | warning |
| SPIRE server down | Fewer SPIRE servers of `dev-cp` than the replica count report up, for 2 minutes. It also fires when the collector of `dev-cp` no longer scrapes the servers | critical |
| Attest gate refusals over 50 in 5 minutes | The attest gates of `dev-cp` refused more than 50 connections in 5 minutes | warning |
| Source limited | The `cluster_jwt` plugin holds a source with no failure tokens, for 5 minutes | warning |
| Set not applied, or a rollback | A cluster has an application out of sync for 10 minutes, or it restored the last good set | warning |
| Collector queue over 80% of its cap | An exporter queue holds more than 80% of its capacity, for 1 minute | warning |
| Source tag overwritten | The telemetry gateway overwrote the source tag of a sender | critical |
| Approval refused | An applier refused a set at the floor or approval check, in the last 5 minutes | warning |
| Root tag restored | The root guard moved the root tag back to the signed root, in the last 5 minutes | warning |
| Approvers behind mgmtd | A cell holds an older approver directory than `mgmtd` for 10 minutes | warning |
| Kiali tunnel down | The Kiali tunnel of a cell is down for 5 minutes | warning |
| Key set refused | A cell refused a key set or an epoch statement, in the last 5 minutes | warning |
| Key set unacknowledged | Cells do not acknowledge a key set of one class for 30 minutes | warning |
| State behind | `mgmtd` is behind the state of its cells and refuses changes, for 2 minutes | warning |
| Held keys | A key check found held cluster keys, in the last 5 minutes | warning |
| Gateway restoring | The gateway uses a restored queue store with no envd sync, for 5 minutes | warning |
| Record frame refused | The gateway refused a record frame of a cell, in the last 5 minutes | warning |
| Admission policy only warns | An admission policy warned in the last 10 minutes, so its binding does not deny | warning |
| KMS unhealthy | `kmsd` failed requests of a cluster in 5 minutes, the cluster has no active KEK, or the status calls no longer reached `kmsd` | critical |

A rule with no data stays in the state OK.

The files are read-only in Grafana, so an edit in the UI does not persist.
Change `internal/dashboards` instead. Then publish the change in these steps:

```sh
mise run obs:dashboards
mise run obs:dashboards:check
mise run images
CELL=management mise run cell:hydrate
CELL=management mise run cell:publish
```

`obs:dashboards` writes the files under `components/observability-store/grafana`.
`obs:dashboards:check` prints each file that differs from the generated output, and it exits 1 when one differs.
The publish makes Argo CD restart `lgtm-0` after about 3 minutes.
The cell gateway is a late harness component, so `cell:publish` does not reach it. Change it with `CELL=dev-cp HARNESS_ONLY=cell-gateway mise run cell:up`.

### Gate of M15

`mise run gate:m15` runs the end-to-end tests of this section. Build the images first with `mise run images`.
The task runs the repair checks of M6 to M9 and the image check of M8. Then it runs the tests whose names start with `TestM15`.
Before the budget clock starts, `gate.sh` runs `gate-m15-intermediate.sh`. It stops the gate with exit status 1 when the intermediate CA of `dev-cp` has less than 7 days left, and it names the owner command `CELL=dev-cp mise run pki:rotate-intermediate`.
Afterwards it scans the logs for a token. `GATE_M15_BUDGET_MINUTES` is 35, and `GATE_M15_TEST_TIMEOUT_MINUTES` is 70.
A Go timeout skips every cleanup, so run `gate:m15:repair` after a timeout.

The gate makes four checks:

1. `TestM15Provisioned` checks that Grafana holds the eight dashboards and twenty-two rules, and that they come from files.
2. `TestM15PanelsReturnData` runs every panel query on a fresh harness. A panel for an event can stay empty.
3. `TestM15EventsShow` runs a revoke, a cut and a key rotation, and it waits for each to show on its dashboard.
4. `TestM15AlertRulesFireAndClear` makes eight rules fire and clear. They are the first four rows of the table, the rows from "Set not applied, or a rollback" to "Source tag overwritten", and the Kiali tunnel rule. The other rules have no live fire-and-clear check in this test.

In the live runs, a revoke showed on Cell health after 11 seconds. The proof of a cut showed after 27 seconds. The proof of a cut is the age of the last export of the cut cell at the telemetry gateway, above 30 seconds.
The Stream column of a cut cell reached 0 after 88 seconds, so the check allows 2 minutes.
The island rule fired after 133 seconds and cleared after 86 seconds.

The alert test pushes synthetic series over OTLP with the resource attribute `service.name` set to `m15-synthetic`.
The group label of each series holds a value that starts with `m15-`. The alert carries the label `synthetic` with the value `true`.
The panels and the variables exclude these series. They stay in Prometheus for 48 hours, and the gate needs no cleanup for them.

`mise run gate:m15:repair` runs `gate:m9:repair`, which heals the cuts, un-revokes the test cells and deletes the namespaces `m9-*`.
It then deletes the namespaces `m15-*`.
Last, it fails with the owner command `CELL=dev-cp mise run pki:rotate-intermediate` when a marker of an unfinished rotation exists, and it keeps the marker.
`mise run gate:m15:repair -- --check` only reports, and it fails with the repair command when it finds a trace.
Each run repeats the restart of `dev-cp` and each live cell, so a run takes several minutes.
`mise run poc:gate -- fast` runs `gate:m10`, `gate:m12`, `gate:m15` and then `gate:m13`, after `gate:m8`.

## Collectors and uplinks

Every cluster runs the StatefulSet `otel-collector` in `observability-system`, at wave 3.
It uses the image `otel/opentelemetry-collector-k8s` 0.164.0, pinned by digest, and a volume of 2 GiB for its queue.
The pod has no SPIRE sidecar. Only its collector container mounts a Kubernetes API token, for the receivers below.

The collector has these parts:

- **Receivers:** OTLP on port 4317 (gRPC), the Prometheus receiver, and `k8s_objects` for the Kubernetes events.
  Port 4318 (HTTP) serves the bundle store only. Its NetworkPolicy admits no other pod on 4318.
- **Scrape jobs:** `envoy` reads port 15090 of each pod with an `istio-proxy` container. `istio-agent` reads port 15020 of the same pods every 30 seconds, and it keeps only `istio_agent_cert_expiry_seconds`. `istiod` reads port 15014, and `argocd` is the fourth job.
  The `argocd` job reads ports 8082 and 8084, and the central server on 8083 in `management`.
  Each cluster adds the jobs in `COLLECTOR_JOBS` of its env file.
  These are `argocd-agent` (8181) in a cell, `spire-server` (9988) in `management` and `dev-cp`, and `argocd-agent-principal` (8000) in `management`.
  Each job copies `pod` and `namespace` into the labels of the data points.
  The metrics ports of the agent (8181), the principal (8000) and the SPIRE server (9988) admit the collector pod only.
  The ports of the Argo CD controller (8082), the repo server (8084), istiod (15014) and Envoy (15090) also admit the node address.
  The policy `allow-from-nodes` admits it on every port.
  The ports of istiod, Envoy in `apps-demo`, the controller and the repo server admit the pods of their own namespace too.
- **Source attributes:** the transform processors delete every form of `k8s.cluster.name`, `platform.plane`, `platform.cell` and `deployment.environment.name`. OTLP data also loses `source_cluster` and `destination_cluster`, but scraped Envoy data keeps them.
  The resource processor then sets the row of its cluster. A pod cannot forge the attributes of another cluster in this collector.
  In `dev-cp` and the cells, the gateway sets the attributes and the two Istio labels again. `management` has no gateway, so its scraped Envoy labels get no second check.
- **Exporter:** one `otlp_grpc` exporter with a timeout of 15 seconds, retries with no end, client keepalive every 30 seconds, and 4 consumers.
  A request has at most 3,000,000 bytes. The gateway refuses a request of more than 1,024 resources, and the exporter then drops the batch.
  The batcher appends resources and counts bytes only. So a request to the gateway has at most 1,000 times the smallest resource of the cluster.
  That bound is 101,000 bytes in `dev-cp` and 129,000 bytes in a cell. `management` exports straight to `lgtm`, which has no resource cap.
  The batcher drops a single record above the bound, and logs it.
  The gateway drops one resource that passes a shape cap of one resource, forwards the others, and reports a partial success.
- **Own metrics:** the collector sends them as OTLP to its own port 4317, so Prometheus holds `otelcol_exporter_queue_size` for every cluster.

| Cluster | `k8s.cluster.name` | `platform.plane` | `deployment.environment.name` | `platform.cell` | Exports to |
| --- | --- | --- | --- | --- | --- |
| `management` | `management` | `management` | absent | absent | `lgtm` |
| `dev-cp` | `dev-cp` | `environment` | `POC_ENV` | absent | the uplink |
| `dev-cell-1`, `dev-cell-2` | the cell | `cell` | `POC_ENV` | the cell | the uplink |

The uplink is the harness component `otel-uplink` in `dev-cp` and in each cell.
It runs `cell-proxy spiffe-client` on port 4319 and a SPIRE agent sidecar. Only the collector of its cluster may reach the port.
In a cell, the uplink has the ID `spiffe://dev.env.poc.internal/cell/<cell>/otel`, a `cluster_jwt` sidecar, and the relay of `dev-cp` on node port 30444 as its upstream. ConfigMap `mgmt-root` holds the roots of `management`.
In `dev-cp`, the uplink has the ID `spiffe://dev.env.poc.internal/cp/otel`, a `k8s_psat` sidecar, and the gateway on the node port 31444 of `management` as its upstream. ConfigMap `peer-root` holds the roots of `management`.
Both uplinks accept only the ID `spiffe://mgmt.poc.internal/telemetry`.
`dev-cp` renders its uplink after the SPIRE server exists, because the sidecar needs the live roots of `dev-cp`.
`cell:verify` compares the node address and the roots in each uplink with the live values. `cell:up` writes them again.

Istio gets the cell name as its cluster name (`global.multiCluster.clusterName`), so `source_cluster` equals the cell.
A sidecar keeps the cluster ID that it had at start. After a change, run the task below for each cluster.
It deletes the pods of every Deployment in the injected namespaces, waits for new Ready pods, and checks `ISTIO_META_CLUSTER_ID` of each `istio-proxy`. It prints one JSON line.
The task deletes pods, because `kubectl rollout restart` writes an annotation that Argo CD then shows as a difference.

```sh
CELL=dev-cell-1 mise run cell:restart-mesh
```

Find the failing hop of a telemetry path with one task. It reads the collector and the uplink in the cluster itself, so the answer does not depend on the path. It reads the gateway counts and the newest sample from management.
It prints one JSON object that names the first failing hop, and it exits with status 1 when a hop fails:

```sh
mise run obs:uplink-status dev-cell-1
```

The queue of a collector is a file on its volume of 2 GiB. `QUEUE_MAX_BYTES` in `components/observability-system/render.sh` bounds each of the three queues at 384 MiB, and `local-path` enforces no size on the claim.
The task reports `queue_file_peak_kib`, the largest size that the queue file reached.
The file shrinks at the start of the collector, and when it is over 100 MiB and its live data falls below 10 MiB.
The value is not the current queue size.
The metric `otelcol_exporter_queue_size` of a cell reaches Prometheus through the same uplink, so it shows the queue only while the path works.

To add a sender of OTLP, add its namespace to `COLLECTOR_SENDERS` in the env file of the cluster, then run `cell:up`.

## Mesh view

The `management` cluster holds one read-only Kiali for both cells, in `mesh-view-system`.
Kiali shows the Istio mesh of each cell, with its namespaces, workloads and traffic graph.
It sees each cell as a separate cluster with its own mesh, and it joins no mesh to another.

The mesh view has these parts:

- Harness component `mesh-view` in each cell, with `cell-proxy` in tunnel mode and a SPIRE agent in the same pod.
  The tunnel dials the relay in `dev-cp` on node port 30445. It accepts only the server ID `spiffe://mgmt.poc.internal/kiali`.
  It serves the requests that come back through the tunnel to the Kubernetes API of the cell, with the token of its own pod.
- Link component `mesh-view-hub` in `management`. The hub is `cell-proxy` with a SPIRE agent.
  It accepts SPIFFE mTLS on node port 31445 from the `dev-cp` node only, and it admits only `spiffe://dev.env.poc.internal/cell/<cell>/mesh-view` for a registered cell.
  For each cell of `MESH_VIEW_CELLS` it opens one plain HTTP port, where only Kiali connects.
- Kiali from the vendored `kiali-server` chart. Kiali reads the Kubernetes API of a cell through the hub port of that cell.
  It reads metrics from `prom-readonly`, a read-only Prometheus proxy in `observability-system`.
  Port 9090 of the store `lgtm` admits only that proxy.

The tunnel allows only reads of the kinds that Kiali shows. The allow-list and the ClusterRole `mesh-view-read` hold the same kinds.
Secrets, logs, `exec`, port forwards and every write get the answer `403 denied` from the tunnel.
The cell Role grants ConfigMaps in `istio-system` only.
Kiali has no log view in this PoC. The tunnel answers `403 denied` to `pods/log` by design, and the feature flag `logs-tab` is off.
Kiali also tries to read the version of each `istiod` through a port forward. The hub refuses it, because the port forward needs a protocol upgrade.
The Kiali log then holds the lines `Failing starting the port forwarding` and `Unable to get version info`, and the page shows no Istio version. This is expected.
Kiali v2.34.1 has no setting that stops this call, so an alert on Kiali errors sees one error line for each cell and minute.
The hub and each tunnel run one replica with the strategy `Recreate`.
The hub reads the registry of cells every 10 seconds, so it refuses a revoked cell at its next connection.
An open tunnel ends at the expiry of the cell leaf.
`mgmtd` publishes the registry, and the hub pod starts again only when the registry signer changes.
The hub passes only the headers `Accept`, `Accept-Encoding`, `Content-Type` and `User-Agent`.
The allow-list of the cell tunnel is the control that limits the requests, and the hub does not repeat it.

The mesh view has these residual limits:

- Code that runs inside the tunnel pod of a cell can use the SVID of that pod. The guard `mesh-view-read-only` limits what its token can write.
- The hub ports are plain HTTP, and Kiali has no SVID. The NetworkPolicy admits only Kiali, but a request through the API server proxy of `management` arrives from a node address, which the policy does not stop.
- The tunnel and `mesh-view-read` read every namespace of a cell, while Kiali reads only `MESH_VIEW_NAMESPACES`.
- `prom-readonly` passes every query expression, because it does not enforce the `query_scope` label. The path is read-only.
- A cell that answers with errors, or not at all, stops the mesh view for every cell, as the next steps describe.
- The login signing key of Kiali is predictable, because it derives from the public root of `management`. No login uses it under the strategy `anonymous`, and the render refuses any other strategy. Kiali can read the key from a Secret, but the External Secrets Operator of `management` serves one namespace only.

Create the mesh view in this order, because Kiali reads its cluster list once at start:

```sh
CELL_UP_SKIP_LINK=1 CELL=management mise run cell:up
CELL=dev-cell-1 mise run cell:up
CELL=dev-cell-2 mise run cell:up
CELL=management mise run cell:link
```

`cell:link` applies the hub first and waits up to 300 seconds until the hub reports the tunnel of each cell up. It reads the state that the hub process serves.
It then applies Kiali. A timeout fails the task and names each cell without a tunnel.
Kiali needs every cell to answer at start, and it has no setting that skips a cluster.
When one cell is absent, Kiali exits with a fatal error at the discovery of that cell (`failed to get server groups: the server is currently unable to handle the request`).
The kubelet starts it again, with a longer wait each time, up to five minutes. The mesh view of the other cell is down too.
Kiali stays up when a cell goes away after it started.
Run `mise run mesh:status` to see which cell, the hub or Kiali is not up. The hub and each tunnel pod serve their own tunnel state on a loopback address, and the task reads it. The state names the cause of the last end of a tunnel: `expiry`, `replaced`, `peer_closed` or `local_close`. A tunnel that the hub replaced with a newer one never reads as down. When the cell is back, Kiali starts within five minutes.
An absent cell takes the mesh view down for every cell. This is a residual limit of the PoC. The fallback is one Kiali for each cell.

Open Kiali on `http://127.0.0.1:20001/kiali`. The page is anonymous and read-only:

```sh
mise run mesh:ui
```

`kubectl port-forward` enters the Kiali pod through the kubelet, so the NetworkPolicy, which admits no pod on port 20001, does not block it.
While `mesh:ui` runs, every pod on the VM can reach the page through `host.docker.internal`. Stop it with Ctrl-C when you are done.

`cell:verify` of a cell checks the tunnel objects, its images, the `dev-cp` node address and ConfigMap `mgmt-root`.
`cell:verify` of `management` also checks the hub listener address, ConfigMap `peer-root` and the tunnel of each cell.
When a tunnel is down, read the state with `mise run mesh:status`. A cell is absent only when its own API does not answer, and then the task names `CELL=<cell> mise run cell:up`. Otherwise the task names `CELL=dev-cp mise run cell:verify`, which finds a left-over firewall rule. `mise run harness:status` names the absent cell in the field `kiali.note`.
For the Prometheus path, run `mise run obs:uplink-status management`.

## Operator status and logs

Run this task to learn whether the PoC is healthy:

```sh
mise run harness:status
```

The task prints one JSON object on each line of standard output, one for each cluster with components, in the order of `harness/topology.yaml`.
The `rogue` cluster has no components, so it has no object. Its health shows as probe failures in `dev-cp`, for example "could not start a probe pod in rogue/default".
Progress lines go to standard error. The exit status is 1 when any value is bad.
The task reads all clusters at the same time. It takes about two minutes, because it runs `cell:verify` on each cluster.
It reads the checks of `cell:verify`, the hops of `obs:uplink-status` and the parts of `mesh:status` from those tasks. Use them for the detail of one part.

Every object has these fields. Later milestones can add fields, but they keep these names:

| Field | Description |
| --- | --- |
| `cluster` | The name of the cluster. |
| `ok` | `true` when every value below is good. |
| `applications` | `total` is the number of Argo CD Applications. `bad` holds one text for each Application that is not Synced and Healthy. |
| `verify` | `ok` is the result of `cell:verify`. `failed` holds the name of each failed check. |
| `telemetry` | `ok` is the result of `obs:uplink-status`. `verdict` names the first hop that fails. `wait` is `true` when the only bad hop is the export of the collector and the store has a fresh sample. This state clears by itself within 5 minutes, and the problem says to wait. |
| `problems` | One sentence for each bad value, with the command to run. |

The object of `management` has these fields too:

| Field | Description |
| --- | --- |
| `agents` | `expected` holds the agent names `<env>-<cell>` of `VIEW_CELLS`. `connected` holds the agents with an open stream to the principal. `missing` holds the others. The task reads the current log of the principal. The kubelet rotates that log after about 10 hours, and the connect line goes with it. An agent with no stream line then counts as connected when the principal logged an event from it in the last 5 minutes. A later line that closes the stream wins. Run `CELL=<cell> mise run cell:verify` for that cell to check its agent. |
| `samples` | The age in seconds of the last Prometheus sample for each `k8s_cluster_name`. |
| `stale_samples` | Each cluster with no sample, or with a sample of 300 seconds or more. |
| `kiali` | `ready` is the state of the Kiali Deployment. `accessible` holds the clusters that Kiali reaches. `missing` holds the cells of `MESH_VIEW_CELLS` that it does not reach. `down_cells` holds the cells without a tunnel at the hub. `absent_cells` holds the cells among them whose own API does not answer. `note` is empty, or says what to do. |
| `mesh` | `ok` is the exit status of `mesh:status`. `lines` holds its output. |

The object of `dev-cp` has the field `gateway`. It holds `epoch`, `epochChangedAt`, `syncedAt`, `outboxItems`, `oldestOutboxAt`, `dropped`, `droppedAt`, `recordOld`, `recordOldAt`, `queued`, `streams`, `mostClaimed`, `lastBindRefusal` and `storeError`.
It holds only `error` when the gateway does not answer.
The `management` object holds `cells`, and each cell has `lastStatusAt`, `unreported`, `oldestUnreportedAt`, `records`, `openOps`, `expiredOps`, `forgedSeen`, `lastRefusal` and `lastHintCheck`.
It also lists `expiredOps`, the operations that expired with no final result, each as `id`, `cell` and `expiredAt`.

A cell that has no cluster gets an object with only `cluster`, `ok`, `absent` and `problems`. `absent` is `true`, and the object has no `applications`, `verify` or `telemetry`.
An absent cell with no problem is `ok`, for example while its first step creates it. The `management` object lists only the cells that have a cluster.
`harness:logs all` skips such a cell and prints one line on standard error. `harness:logs <cell>` for it gives one error line with the portal command.
The journal of the host service and its step logs hold times from the clock of the Mac. `mgmtd` and the cell controller write times from the clock of the VM.
`harness:status` compares each time with the clock that wrote it.

`mise run harness:status` exits 1, and prints the next command, in these cases for provisioning:

| Case | Command |
| --- | --- |
| A requested cell is invalid for more than 5 minutes, no step is open, no step runs the `admitting` stage, and no admit stage ended in the last 5 minutes | `CELL=<cell> mise run cell:verify` |
| An open step is expired, `failed`, `failed_final` or `refused` | `mise run portal -- retry --cell <cell>` |
| A journal entry in a stage has a heartbeat older than 2 minutes, or its stage runs longer than its timeout plus 5 minutes | `mise run hostsvc:serve -- restart --force` |
| `step-status` is older than 90 seconds while a step is open | `CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:restart` |
| A step has a host error that started more than 2 minutes ago | `mise run hostsvc:serve -- restart` for `hostsvc_untrusted`, `mise run hostsvc:serve -- status` for `hostsvc_unavailable` |
| A requested cell has no cluster and no open step | `mise run portal -- recreate --cell <cell>` |
| A cluster of a cell exists, and the cell is not requested | `mise run portal -- request --cell <cell>`, or `CELL=<cell> mise run cell:down` |
| A cell is neither requested nor live | `mise run gate:m6:repair` while the marker `build/gate/m6-provision` exists, else `mise run portal -- request --cell <cell> --wait` |
| The admit lists of `dev-cp` differ from the live cells | `CELL=dev-cp mise run cell:up` |
| The host service has no `dev-root.crt`, trusts other keys than `mgmtd` holds, or knows an older spec revision for more than 2 minutes | `mise run hostsvc:serve -- sync`, or the `mgmt-api` link |
| The host service knows a spec revision above the one that `mgmtd` signed | `mise run hostsvc:serve -- spec --reset` |
| The journal of the host service does not parse | `mise run hostsvc:serve -- steps --reset` |

A live cell that is not bound gets the problem `is not bound` with `CELL=<cell> mise run cell:up`. While a stage of that cell runs, the problem names the stage and says to wait, because `cell:up` would compete for the cluster lock. An absent cell never gets it, because `cell:up` refuses an absent cell.
A `failed` step that the cell controller sends again soon gets a note with the retry time, and no retry command. It gets the command when it stays `failed` 30 seconds past that time.
`gate:m6:repair --check` finds a journal entry past its stage timeout plus 5 minutes, and a live cell that `mgmtd` does not hold as requested.

`mise run harness:status` exits 1, and prints the next command, in these cases for signed work:

| Case | Command |
| --- | --- |
| The gateway reports a store error | `mise run gw:reset` |
| `envd` synced with the gateway more than 2 minutes ago | Read the log of `envd`, then `CELL=dev-cp mise run cell:up` |
| The oldest outbox item is older than 2 minutes while `mgmtd` answers | `mise run gw -- outbox` |
| The gateway dropped an item in the last 15 minutes | `mise run gw -- outbox` |
| The gateway refused an older record in the last 15 minutes | `CELL=dev-cp mise run cell:up` |
| A bound cell has no stream at the gateway | `CELL=<cell> mise run cell:up` |
| One operation was claimed more than 3 times by one cell | `mise run ops -- trace <id>` |
| A bound cell sent no status in the last 2 minutes | `CELL=<cell> mise run cell:verify` |
| A cell has unreported items older than 5 minutes, or more than 800 records | `CELL=<cell> mise run cell:verify` |
| An operation expired in the last 15 minutes with no final result | `mise run ops -- close <id>` |
| A hint check of a cell is `keys_untrusted`, `issuer_untrusted`, `issuer_unavailable` or `error` | The command in the problem text |

`cell:verify` owns three more checks. `harness:status` includes them in the `verify` field of `dev-cp`. They cover the sync and the store error of the gateway, the record revisions that the gateway holds, and the ConfigMap `attest-hints`.
A failure of one of them shows in `verify.failed`, and its repair command is in `problems`.
The sync case then shows twice, once from `cell:verify` and once from the gateway field.

While a cell is down, Kiali cannot start. It stops during discovery and restarts with longer waits.
It recovers about five minutes after the cell returns.
A cell counts as absent only when its own API does not answer.
In this state, `kiali.ready` is `false` and `kiali.absent_cells` names the cell.
The field `kiali.note` says so and gives the command, for example `CELL=dev-cell-2 mise run cell:up`.
When a tunnel is down and the cell API answers, the cell is not absent. The note then says that the cell has no tunnel at the hub, and points to `mise run mesh:status`.
When every tunnel is down and the cell APIs answer, the note also points to `CELL=dev-cp mise run cell:verify`.
That check names a firewall rule that a stopped gate run left.
The same sentence appears in `problems`.

To read the logs of a hop, run this task with a cluster, or `all`, and a label selector:

```sh
mise run harness:logs all app.kubernetes.io/name=argocd-agent-principal
```

The task prints the JSON log lines of the pods that match, one on each line, with the added fields `cluster`, `namespace`, `pod` and `container`.
A line that is not JSON becomes `{"cluster": ..., "raw": ...}` with the same fields.
A line that already has a `cluster` field keeps its value in `source_cluster`.
A cluster that the task cannot read gives one error line with its name, and the exit status is 1 at the end.
`LOGS_TAIL` sets the number of lines for each container, 200 by default, and `LOGS_SINCE` limits their age, for example `10m`.

Each stream has hops. Read the log of the first hop that fails, from the source to the store:

| Stream | Hop | Cluster | Selector `app.kubernetes.io/name=` |
| --- | --- | --- | --- |
| View | Agent and its `cell-proxy` | cell | `argocd-agent` |
| View | Relay | `dev-cp` | `relay-view` |
| View | `cell-proxy` and principal | `management` | `argocd-agent-principal` |
| Telemetry | Collector | any | `otel-collector` |
| Telemetry | Uplink | cell, `dev-cp` | `otel-uplink` |
| Telemetry | Relay | `dev-cp` | `relay-telemetry` |
| Records | Cell gateway | `dev-cp` | `cell-gateway` |
| Records | Executor of the environment | `dev-cp` | `envd` |
| Telemetry | Gateway | `management` | `telemetry-gateway` |
| Telemetry | Store | `management` | `lgtm` |
| Mesh view | Tunnel pod | cell | `mesh-view` |
| Mesh view | Relay | `dev-cp` | `relay-view` |
| Mesh view | Hub | `management` | `mesh-view-hub` |
| Mesh view | Kiali | `management` | `kiali` |

The `cell-proxy` logs carry a `reason` field when they refuse a peer or a request. The values are:

| Reason | Description |
| --- | --- |
| `peer_untrusted` | The certificate of the peer does not chain to the peer bundle. A copy of a root is old. |
| `peer_not_allowed` | The ID of the peer is not the expected ID, or the registry does not list it. |
| `subject_mismatch` | The token of a request names another agent than the connection. |
| `request_not_allowed` | The request is not one that the backend serves. |
| `upstream_unavailable` | The backend cannot reach its upstream. |
| `overloaded` | The server holds its maximum number of connections. |
| `no_client_cert` | The client sent no certificate, as a probe does. |
| `protocol_not_h2` | The handshake did not agree on HTTP/2. |
| `handshake_failed` | The handshake failed for another reason, for example a timeout. |
| `request_too_large` | The gateway refused an export that is over a size limit of the gateway or of its upstream. |
| `resource_refused` | One resource of an export is over a size limit. The gateway drops it and forwards the other resources. |
| `proof_missing` | A cell source sent no proof, or the proof frame did not arrive in time. The log message is `proof refused`. |
| `proof_invalid` | The proof of a cell source failed a check. The log message is `proof refused`, and the line carries the detail. |

The hub and each tunnel pod also log the end of a tunnel as `tunnel_down` with a `cause`: `expiry`, `replaced`, `peer_closed` or `local_close`.
A tunnel that the hub replaced with a newer one never counts as down.

## Add or remove a cell

A cell is an entry in `harness/topology.yaml` and a file `cells/<cell>.env`.
To add a cell, for example `dev-cell-3`, follow these steps:

1. Add the cluster to `harness/topology.yaml`, with pod and service subnets that overlap no other subnet, and the component sets `base-cell`, `cell-identity`, `argocd-agent`, `otel-uplink` and `mesh-view`.
2. Copy `cells/dev-cell-2.env` to `cells/dev-cell-3.env`. Set `CELL_NAME`, `CELL_MESH_TRUST_DOMAIN`, and a `CELL_BUNDLE_STORE_PORT` that no other cell uses.
3. Add the cell to `SPIRE_AGENT_CELLS` in `cells/dev-cp.env`, and to `VIEW_CELLS` and `MESH_VIEW_CELLS` in `cells/management.env`.
   Give the cell a hub port in `MESH_VIEW_CELLS` that no other cell uses. Add `mesh-view-system` to `COLLECTOR_SENDERS` in the env file of the cell.
   The SPIRE server renders a node alias `cell/<cell>/agents/<role>` and a role entry for each subject of `SPIRE_CELL_SUBJECTS`. `mgmtd` signs the record of the cell when its `celld` binds.
   The relay admits the node address of the cell.
4. Change the cluster count in `TestValidateAcceptsHarnessTopology` of `internal/topology`, which checks the real file.
5. Give the catalog to `mgmtd`. Ask the portal for the cell. Then link `management`. The step creates the cluster, admits it in `dev-cp` and bootstraps it:

   ```sh
   CELL=management LINK_ONLY=mgmt-api mise run cell:link
   mise run portal -- request --cell dev-cell-3 --wait
   CELL=management mise run cell:link
   mise run harness:status
   ```

   `CELL=dev-cell-3 mise run cell:up` fails while the cluster is absent, and it prints the portal command.

`harness:up`, `harness:verify`, `harness:status`, the image check of `gate:m2` and the cell loops of the end-to-end tests read the cells from `harness/topology.yaml`.
The M2 rejection and renewal tests use `dev-cell-1` and `dev-cell-2` by name, because each test gives one of them its own role.

To remove a cell, run `mise run portal -- withdraw --cell <cell>`. It retires the record of the cell and cancels its step.
Then run `CELL=<cell> mise run cell:down`. It deletes the cluster, renders `dev-cp` again with no rule for the cell, and runs the link of `management`.
Then remove the cell from `SPIRE_AGENT_CELLS`, `VIEW_CELLS` and `MESH_VIEW_CELLS`. Remove its entry in `harness/topology.yaml` and its `cells/<cell>.env`.
Then run `CELL=dev-cp mise run cell:up` and `CELL=management mise run cell:link`, which remove the view record of the cell.
The link keeps the agent namespace `<env>-<cell>` in `management`. Delete it with `mise x -- kubectl --context kind-management delete namespace <env>-<cell>`.
Then run `CELL=management mise run cell:verify`, which passes when no object of the cell is left.
The server keeps the entries of the old agents of that cell until they expire and it prunes them.
To end them at once, evict each agent of the cell:

```sh
mise x -- kubectl --context kind-dev-cp -n spire-system exec spire-server-0 -c spire-server -- \
  /opt/spire/bin/spire-server agent list -socketPath /run/spire/sockets/api.sock
mise x -- kubectl --context kind-dev-cp -n spire-system exec spire-server-0 -c spire-server -- \
  /opt/spire/bin/spire-server agent evict -socketPath /run/spire/sockets/api.sock -spiffeID <agent ID>
```

## Size and time

`gate:m1` and `gate:m2` run only on this Mac, against the local clusters. CI runs `mise run test` and `mise run lint`.
`harness/versions.env` holds the expected tool versions and the time budgets of `gate:m1`, `gate:m2` and `gate:m3`.
`harness:preflight` fails when a tool version or the Colima profile `poc` differs from that file.
`harness:size` prints the memory and CPU of every node container and of `registry-mirror`.

Two runs from clean on 2026-11-09, each with `harness:down` and then `harness:up`, gave these durations.
Neither run needed a manual step. `secrets:connect` ran inside the `dev-cp` step.

| Run | `harness:up` | `management` | `dev-cp` | `dev-cell-1` | `dev-cell-2` |
| --- | --- | --- | --- | --- | --- |
| 1 | 16 minutes 53 seconds | 195 s | 271 s | 183 s | 223 s |
| 2 | 16 minutes 53 seconds | 217 s | 220 s | 233 s | 201 s |

The rest of each run creates the five clusters, in about 100 seconds, and builds the images, in about 15 seconds.
`harness:verify` passed every check in both runs.
After each run, `gate:m1` took 104 and 105 seconds, and `gate:m2` took 400 and 401 seconds.

A run from clean on 2026-11-13, with the M3 components, took 21 minutes 53 seconds and needed no manual step.
`secrets:connect` ran inside the `dev-cp` step.

| Run | `harness:up` | `management` | `dev-cp` | `dev-cell-1` | `dev-cell-2` |
| --- | --- | --- | --- | --- | --- |
| 2026-11-13 | 21 minutes 53 seconds | 281 s | 231 s | 211 s | 244 s |

The image build took 25 seconds. The rest of the run creates the five clusters and runs the link phase of `management`.
`harness:status` and `harness:verify` passed.
After the run, `gate:m1` took 131 seconds, `gate:m2` took 453 seconds, and `gate:m3` took 2,611 and 2,613 seconds.
A run from clean with the M4 components took about 26 minutes for `harness:up`, plus about 5 minutes of wait for `secrets:connect`.

After the second `gate:m3` run, the five node containers used about 11 GiB of memory in total:

| Container | Memory | CPU |
| --- | --- | --- |
| `management` | 3.7 GiB | 11 percent |
| `dev-cp` | 2.3 GiB | 35 percent |
| `dev-cell-1`, `dev-cell-2` (each) | 2.1 to 2.2 GiB | 13 to 20 percent |
| `rogue` | 0.6 GiB | 4 percent |
| `registry-mirror` | 60 MiB | 0 percent |

The VM reports 11.6 GB of 40 GB in use, and 22 GB more in the file cache.
After the M4 rebuild drill, `management` used 3.5 GiB, `dev-cp` 2.4 GiB, and each cell 2.2 GiB.
The VM then reported 11.7 GB in use.

`gate:m1` prints its elapsed time. It fails when the run takes longer than `GATE_M1_BUDGET_MINUTES`.
The budget is 3 minutes. This is 1.5 times the slowest run of 104 seconds, rounded up to the next minute.
`gate:m1` runs only the clock check of the end-to-end prechecks. The M2 prechecks run for `gate:m2`, and for a direct `go test` run with no `-run` pattern.
`gate:m2` fails when the run takes longer than `GATE_M2_BUDGET_MINUTES`.
The budget is 14 minutes. This is 1.5 times the slowest run, 547 seconds, rounded up to the next minute.
In that run, the cleanup of the key rotation test waited a few minutes for kubelet to start `kube-controller-manager` again.
Many API server restarts in a short time raise that back-off, up to 5 minutes.
Other runs took 312 to 471 seconds.
The M2 key rotation test restarts the API server of `dev-cell-1` twice, and it takes two to three minutes of that time.
`gate:m3` fails when the run takes longer than `GATE_M3_BUDGET_MINUTES`.
The budget is 115 minutes. This is 1.5 times the slower of two runs, 4,428 seconds on 2026-11-24, rounded up to 5 minutes.
The test timeout of `go test` is twice the budget, with a floor of 30 minutes.
Because of this, the budget check reports a slow run before the timeout ends it.
This gives `gate:m1` 30 minutes and `gate:m3` 230 minutes. `gate:m2` has 60 minutes from `GATE_M2_TEST_TIMEOUT_MINUTES`.
The budgets of `gate:m3`, `gate:m6`, `gate:m6:provision` and `gate:m9` come from runs of 2026-11-24. The host scripts ran 2.5 to 5 times slower in those runs than in the M8 runs.
`TestM3StatusHealthy` takes about seven minutes. Earlier tests restart the SPIRE server of `management`, and `obs:uplink-status` counts exporter failures of the last five minutes. `TestM3VerifyDetectsPeerRootDrift` takes about 80 seconds.
The tests of the mesh view add about ten minutes. The tests of the telemetry store add about two minutes. The collector tests add about eight minutes. The rogue telemetry test waits 3 minutes on purpose, and the check of every cluster waits for the signals to arrive. The probes of `TestM3LgtmHardened` and the three dial tests of `TestM3TelemetryNodePortAdmission` run in parallel, and the gateway exports metrics every 10 seconds, to keep that time short.
`gate:m3` writes the events of `go test -json` to `build/gate-m3.json`, and the duration of each test, slowest first, to `build/gate-m3-durations.txt`.
`gate:m4` fails when the run takes longer than `GATE_M4_BUDGET_MINUTES`.
The budget is 40 minutes. This is 1.5 times the slower of two runs, 1,586 seconds on 2026-11-13, rounded up to the next minute.
The test timeout of `gate:m4` is 80 minutes. `TestM4StatusShowsSpec` takes about 2.5 minutes.
Each test that changes a cell record links the three registry components again in its cleanup, and that adds gate time.
It prints the twelve slowest tests at the end.
The slowest tests are the management CA rotation (574 seconds) and the rogue telemetry test (246 seconds).
The rogue test waits 180 seconds on purpose. The fresh-namespace dial tests take 97 seconds.
`gate:m5` fails when the run takes longer than `GATE_M5_BUDGET_MINUTES`.
The budget is 80 minutes. This is 1.5 times the slowest M5 run before the fixes, 3,096 seconds of tests on 2026-11-15 (UTC), rounded up to 5 minutes.
The test timeout is 160 minutes, twice the budget.
`gate:m5:soak` has its own budget of 40 minutes, and `gate:m5:drill` has a test timeout of 65 minutes, set by `GATE_M5_DRILL_TEST_TIMEOUT_MINUTES`.
All times of the next paragraph are wall time in seconds, measured on 2026-11-15 and 2026-11-16 (UTC).
`gate:m1` took 108 seconds, `gate:m2` 490 and 453 seconds, `gate:m3` 2,693 seconds and `gate:m4` 791 seconds.
The other gates took 592 seconds for `gate:m4:rotate` and 1,764 seconds for `gate:m5:soak`.
The gate `gate:m5:drill` took 440 seconds with the wait for the result of X.
The last full `gate:m5` took 3,060 seconds on 2026-11-16 (UTC).
Two runs from clean with the M5 components took 1,730 and 1,507 seconds for `harness:up`.
After the second run, the five node containers used about 11 GiB of memory in total:

| Container | Memory | CPU |
| --- | --- | --- |
| `management` | 3.6 GiB | 12 percent |
| `dev-cp` | 2.4 GiB | 15 percent |
| `dev-cell-1`, `dev-cell-2` (each) | 2.0 to 2.2 GiB | 11 to 12 percent |
| `rogue` | 0.6 GiB | 4 percent |
| `registry-mirror` | 51 MiB | 0 percent |

The VM reported 11.3 GB in use and 22 GB in the file cache.
The numbers come from `harness:size` after `gate:m5:drill`.
The rebuild of `management` took 21 minutes 36 seconds from `cell:down` to the first `harness:status` that exited 0. The first `harness:status` failed only on collector export retries, which clear by themselves within 5 minutes.
The slowest M5 tests are the key rotation tests, about 6 to 11 minutes each, and `TestM5DevCPCannotPoseOnReports`, about 6 minutes.
The budgets do not cover `harness:up`.

M6 measured values come from the live part of Task 11. Each value below is a marker until that run writes it:

| Value | Result |
| --- | --- |
| `harness:up` from clean with the portal | 1674 seconds (27 minutes 54 seconds), 2026-11-18, with both cells built through the portal. The first `harness:status` failed only on collector export retries |
| `harness:up` run again, with both cells valid | 181 seconds, 2026-11-18, then `harness:status` exited 0 |
| Rebuild drill of `management` | 23 minutes 35 seconds, 2026-11-18: `cell:down` 3 s, `hostsvc -- up --only management` 27 s, `cell:up` of `management` 237 s, `mgmt-api` link 25 s, `cell:up` of `dev-cp` 81 s, `portal -- request` 1 s, `portal -- wait` 61 s, `cell:up` of each cell 57 s and 59 s, the last link 229 s, then `harness:status` |
| `gate:m6`, two runs | 947.8 seconds and 964 seconds (2026-11-17 UTC), 14 tests, both pass |
| `gate:m6:provision`, two runs | 1327.5 seconds and 1431.4 seconds (2026-11-17 UTC), both pass. In the second run both steps were done 15 minutes 6 seconds after the request |
| `gate:m6`, two runs again | 1549 seconds and 1583 seconds (2026-11-24 UTC), both pass |
| `gate:m6:provision`, two runs again | 3276 seconds and 3046 seconds (2026-11-24 UTC), both pass |
| `GATE_M6_BUDGET_MINUTES` and `GATE_M6_PROVISION_BUDGET_MINUTES` | 40 and 85 minutes, 1.5 times the slower run of 2026-11-24, rounded up to 5 minutes. The test timeout of `gate:m6:provision` stays at its floor of 210 minutes |
| `harness:size` after the runs | 2026-11-18: `management` 3.4 GiB, `dev-cp` 2.5 GiB, each cell 2.2 GiB, `rogue` 0.6 GiB, `registry-mirror` 77 MiB. The VM used 11.7 GB and held 23.6 GB in the file cache |

M7 measured values come from the live part of M7. Each value below is a marker until that run writes it:

| Value | Result |
| --- | --- |
| `gate:m7`, two runs | 731 seconds and 737 seconds (2026-11-18), both pass, 13 tests. The slowest test is `TestM7InterceptCellProxyHops`, about 5.4 minutes |
| `GATE_M7_BUDGET_MINUTES` | 20 minutes, 1.5 times the slower run, rounded up to 5 minutes. The go test timeout is 40 minutes |
| Longest policy window of a new pod in `dev-cell-1` | 807 ms to 1.1.1.1:443 and 801 ms to the SPIRE node port of `dev-cp` (2026-11-18, four runs) |

M8 measured values come from the live part of M8:

| Value | Result |
| --- | --- |
| `harness:up` on a live harness | 213.64 seconds, 2026-11-19. Step 8 published a signed set to `dev-cp` and to each cell |
| `gate:m8`, two runs from a clean harness | 3993 seconds and 4007 seconds (2026-11-19), both pass, 22 tests of which 1 is skipped with `-short`. The slowest test is `TestM8BadArgocdSetNeedsRepair`, about 16 to 17 minutes |
| `GATE_M8_LONG=1 mise run gate:m8 -- -run TestM8CpAdmitStageSigned` | 531 seconds (2026-11-19), pass |
| `GATE_M8_BUDGET_MINUTES` and `GATE_M8_TEST_TIMEOUT_MINUTES` | 105 and 210 minutes, 1.5 times the slower run rounded up to 5 minutes, and twice the budget |
| `gate:m3` | 2682 seconds (2026-11-19). A first run failed 16 tests, and the second run passed |
| `gate:m5` | 3008 seconds (2026-11-19), pass |
| `gate:m6` | 942 seconds (2026-11-19), pass |
| `gate:m6:provision` | 1385 seconds (2026-11-19), pass. Both steps were done 14 minutes 4 seconds after the request |
| `gate:m7` | 734 seconds (2026-11-19), pass |

M9 measured values come from the live part of M9:

| Value | Result |
| --- | --- |
| `GATE_M9_BUDGET_MINUTES` and `GATE_M9_TEST_TIMEOUT_MINUTES` | 430 and 270 minutes. The budget is 1.5 times the slower run, rounded up to 5 minutes. `TestM9IslandsHold` took 199 minutes, under the timeout |
| `gate:m9` | 17105 seconds and 16198 seconds (2026-11-24 UTC), from Phase 0 to the end of Phase 7, both pass with an SVID lifetime of 1 hour |

## Malicious cell tests

The M7 tests try to break each identity check of the PoC. A test points a client at an impostor server.
For some hops the real client needs an SVID from its own pod, so a probe with the same TLS checks replaces it.
Another test puts a forwarder between a client and the real server, and changes one byte.
Most tests check the reason code of the rejection. The scan tests check the set of open ports.
A client that verifies its peer sends nothing to an impostor. Each impostor test counts the bytes after the handshake.
For the hops that use `tlsdial`, a control shows that a probe that does not verify its peer sends 32 bytes.

Build the images, and then run the tests:

```sh
mise run images
mise run gate:m7
```

`gate:m7` stops before the tests when `registry-mirror` runs with deletes on, because the registry test deletes a manifest.
In that case, run `mise run hostsvc -- up`. The host service recreates the registry and keeps its volume.

Each test runs in a namespace with the prefix `m7-` and the label `cell.poc.internal/e2e=true`.
The registry delete test is an exception, and it runs in `rogue/default`.
`TestM7PrincipalLoopbackOnly` is another exception. It adds an ephemeral container to the principal pod.
The container stays in the pod spec until the pod restarts, and `gate:m7:repair` cannot remove it.
A test that needs the host network makes its own `m7-` namespace with Pod Security `privileged`.
No test changes the label of a namespace that a bundle owns.

If a run stops early, repair the clusters:

```sh
mise run gate:m7:repair -- --check
mise run gate:m7:repair
```

The first command lists each `m7-` namespace that is left.
The second command deletes them in every cluster and waits until none is left.
It also deletes the pods of the registry test in `rogue/default`.
It is safe to run again.

## Side effects of gate:m2

`gate:m2` changes the clusters while it runs, and it puts them back before it ends:

- It serves two signed sets of `dev-cp` through `mgmtd`: one with an entry under `/m2-test/`, for about two minutes, and then the live set again.
  It needs `mgmtd` and the registry mirror, as `gate:m8` does.
  A passing run removes its line from `build/gate/m8-bundles`. A failed run leaves the line, and `gate:m8:repair` then publishes the set of `dev-cp` again.
- It replaces the `celld` pod in each cell, so the SPIRE server keeps about six old agent entries until it prunes them, one hour after they expire.
- It removes the `celld-token` RoleBinding of `dev-cell-2` for about a minute, and then applies it again from the harness bundle.
- It edits the API server manifest of `dev-cell-1` on the node and signs tokens with a test key for two to three minutes.
- After the edit, it makes sure that `kube-controller-manager` of `dev-cell-1` runs a new container, because it keeps a token for each controller in memory.
  kubelet can delay that container by its restart back-off, up to 5 minutes.
  Until it runs, no controller of `dev-cell-1` replaces a pod.
  The repair reads the start of the API server from the container runtime on the node.
  It does not read the mirror pods, because their status can still show the old containers.
  It stops a manager or scheduler container that started before the API server, and it reads the Lease holder first.
  Then it waits until each component runs a container that started after the API server and holds a live Lease.
  After a stop, the Lease needs a new holder, because the old process renews its Lease against the new API server before the stop.
- It replaces each pod of `dev-cell-1` that received a token from the test key.
  The repair replaces the pods one at a time, in four ranks.
  The ranks are `kindnet` and `kube-proxy`, `istio-cni-node`, `istiod`, and all other pods.
  `kube-proxy` routes the service address of the API server, so it comes before every pod that needs that address.
  An app pod waits for a certificate from `istiod`, so an `istiod` with a token of the old key goes before it.
  A Deployment outside the harness and outside Argo CD gets a rollout restart, so `coredns` keeps one ready pod.
  The other pods are deleted, and their controllers create them again.
  While the `kindnet` pod restarts, NetworkPolicy fails open, as the residual limits in `docs/design/poc-scope.md` say.

A run that stops before its cleanups, for example after Ctrl-C, a go test timeout or a closed terminal, can leave these changes in place.
The next `gate:m2` run then stops before its other checks.
`CELL=dev-cp mise run cell:verify` and `CELL=dev-cell-1 mise run cell:verify` fail.
Each of them prints the repair command:

```sh
mise run gate:m2:repair
CELL=dev-cp mise run cell:verify
CELL=dev-cell-1 mise run cell:verify
```

The repair puts back the bundles of `dev-cp` and the API server of `dev-cell-1`, and it is safe to run again.
The repair, the gate prechecks and `cell:verify` in `dev-cp` take `build/dev-cp/published.env` of this checkout as the truth, which the last `cell:publish` from this checkout wrote.
After a publish from another checkout, run `CELL=dev-cp mise run cell:up` here instead of the repair.
It usually takes a few minutes.
Each wait has a bound, and the log names it.
The fixed waits add up to about 20 minutes, and each replaced pod adds up to 3 minutes.
kubelet back-off alone can take 5 minutes of that time.
New pods of `dev-cell-1` wait while `kube-scheduler` is in kubelet back-off, so the repair waits for its Lease before it replaces pods.
A rollout restart that does not finish in 120 seconds is logged, and the final wait for every workload decides.
After many key switches in a row, the back-off of the controller manager grows. This is a residual limit in `docs/design/poc-scope.md`.
A repair in the cleanup of a test can outlast the `go test` timeout in the worst case.
The next run then stops in its precheck and prints the repair command.
Only one repair runs at a time. A repair holds the lock `build/gate-m2-repair.lock`, and a second repair or a gate precheck refuses to start beside it.
A stopped run can also leave probe objects in `cell-identity-system`, and the next gate run deletes them.
If the precheck reports a missing `celld-token` RoleBinding, run `CELL=<cell> mise run cell:up` for that cell.

## Side effects of gate:m3

`gate:m3` changes the clusters while it runs, and it puts them back before it ends:

- It patches the management copy of the Application `apps-demo` of `dev-cell-1`, with an annotation, a sync operation and a status. The agent refuses each change. A cleanup removes the test annotation and the operation.
- It makes a Role, a RoleBinding, a ClusterRole, a ClusterRoleBinding, a Namespace `view-guard-test` and a ServiceAccount in each cell, for about 10 seconds. Each object has the label `poc.internal/test=view-guard`. The Roles bind to the group `poc:guard-test`, so the real agent never holds them.
- It sends server-side dry runs as the agent ServiceAccount. These make no change. It also mints bound tokens of 10 minutes for the SPIRE audience.
- It replaces the agent Pod of `dev-cell-1`. The new Pod attests again, and the SPIRE server keeps the old agent entry until it prunes it.
- It rotates the view keys of the principal, rotates the CA of the SPIRE server in `management`, and restarts that server. The agents connect again within two minutes.
- It starts test pods in fresh namespaces of every cluster, and it deletes them.
- It rotates the Grafana admin password in `management` once. The Secret `grafana-admin` then holds a new value, and the old value stops working.
- It deletes the `relay-view` pod in `dev-cp` and the Kiali pod in `management`. It scales `mesh-view` to zero in both cells for up to 30 seconds, and then applies the bundle again.
- It changes ConfigMap `mesh-view-system/mgmt-root` in `dev-cell-1` for about 80 seconds, so that `cell:verify` can show the drift. The running tunnel keeps its roots. If a run stops hard, the next start of the tunnel pod fails to verify the hub. Run `mise run gate:m3:repair`, which applies the live roots of `management` again.
- It adds two firewall rules on the `dev-cp` node that drop the packets between the relay and the hub, for up to four minutes in total. The test removes them, and a timer in the node removes them after 120 seconds. If a run stops hard, `mise run cell:verify` of `dev-cp` fails and names the repair. Run `mise run gate:m3:repair`, which also removes these rules.
- It sends test metrics, logs and spans through the telemetry gateway as `dev-cell-1` and `dev-cp`. The store keeps them under unique markers for 48 hours, then each component deletes them.

A run that stops before its cleanups can leave objects with the label `poc.internal/test` in a cell.
`cell:verify` fails on each of them, and on any binding for the agent ServiceAccount or the test group that the render does not hold.
The next `gate:m3` refuses to start. Each of them prints the repair command:

```sh
mise run gate:m3:repair -- --check
mise run gate:m3:repair
```

The repair deletes every object with the label, waits until each one is gone, and is safe to run again.

In normal operation the agent logs one error line for each event of the principal that it cannot apply.
Each line says `cannot patch resource "applications"`, because the Role of the agent has no write verb.
This is the expected answer of RBAC, and it is not a guard denial.
A guard denial names the policy.
To list the denials of the policy, run `mise x -- kubectl --context kind-<cell> -n argocd logs deploy/argocd-agent -c spire-agent | grep argocd-agent-read-only`.
In normal operation this prints nothing.

## SVID lifetimes and sleep

`SPIRE_SVID_TTL` in `cells/dev-cp.env` sets the lifetime of agent and workload SVIDs.
The value is `1m`, so a gate sees two renewals in about a minute.
The slow tier of M9 runs with `1h`. `mise run svid-ttl -- set 1h` switches `dev-cp`, and `mise run svid-ttl -- restore` switches it back, as [Gate of M9](#gate-of-m9) describes.
For an environment that stays up without gates, change the value to `1h` in `cells/dev-cp.env`, and run `CELL=dev-cp mise run cell:up`.
A value in the shell environment has no effect, because mise and `scripts/lib.sh` load `cells/dev-cp.env` after the shell.
The render accepts values from `1m` to `4h`, which is `ca_ttl` divided by 6.
`cell:verify` in `dev-cp` checks that the server runs the value of `SPIRE_SVID_TTL`.

With `1m`, a sleep of the Mac longer than about half a minute lets agent SVIDs expire. With `1h`, the limit is about half an hour.
An agent with an expired SVID exits, and its new container attests as a new agent.
The Mac must stay awake for the whole gate, so run a keep-awake tool while the gate runs.
macOS still sleeps when you close the lid on battery power, whatever tool runs.

After a sleep, follow these steps:

1. Run `CELL=<cluster> mise run cell:verify` for `dev-cp`, `dev-cell-1` and `dev-cell-2`.
2. If new pods stay in `ContainerCreating` and the events show `Unauthorized` from `istio-cni`, delete the `istio-cni-node` pod of that cell.
   Its DaemonSet creates a new pod with a new token.
3. If `celld` holds no current SVID, run `CELL=<cell> mise run cell:restart`.
4. If a gate stopped during the sleep, run `mise run gate:m2:repair`.

## Restart of the VM

`harness:restart-check` stops and starts the VM, waits until every node is Ready, and runs `gate:m1`.
On 2026-11-08 the clusters did not survive a restart.
All five nodes returned to Ready within seconds.
The workloads did not recover: `istiod` and the Istio CNI pod stayed not Ready, and the mesh pods stayed in `Unknown` or `istio-validation` back-off.
Eight of the 15 `cell:verify` checks failed, and the first `gate:m1` run failed one test.
On 2026-12-04, a restart of Colima kept all kind clusters running, and every node had a new address.
A restart therefore has two results.
When the workloads do not recover, run `mise run harness:down` and `mise run harness:up`.
When only the node addresses moved, run `mise run harness:readdress`, as the end of this section describes.

The restart check ran again on 2026-11-15 and 2026-11-16, and the result was the same.
After the second restart, the gateway pod `cell-gateway-0` stayed in `CrashLoopBackOff` for at least 6 minutes, with the error `x509 source from the workload api: context deadline exceeded`.
The gateway epoch could not be read, so the check does not show that the gateway state survives a restart.
Every node had a new address, and the policies of `dev-cp` still held the old addresses.
The last step, `gate:m1`, then found ports 30081 and 30443 to 30445 open on `dev-cp` from `rogue`.
`rogue` held an address that a cell had held before.
The SPIRE server policy admits the cell addresses on port 30081, and the relay policy admits them on ports 30443 to 30445.
The same old addresses also reach two more groups of ports, which the scan did not show because the gateway pod did not run.
The gateway ports 30450 and 30451 admit the old cell addresses in their ingress rules and in the `--cell-node` check.
The policies of `management` admit the old `dev-cp` address on port 8446 and on the view ports 31443 to 31445.
The identity checks still hold.
A pod of `rogue` at an old address reaches only the unauthenticated surface that a pod on a cell node already has.
The real cell, at its new address, is shut out.
The `gate:m1` step is expected to fail after a restart, and a pass does not show that the harness works.
When the workloads also did not recover, rebuild with `harness:down` and `harness:up`.
A run of `CELL=dev-cp mise run cell:up` alone does not repair the policies of `management`.

`mise run harness:readdress --check` lists each cluster whose node address moved and each NetworkPolicy rule that names an old address.
It also lists each cluster whose `coredns` NetworkPolicy holds other DNS ports than the node (`dns`).
The node gets new DNS ports at each restart of its container, even when its address stays the same.
Then CoreDNS cannot resolve outside names until you run `mise run harness:readdress`.
It changes nothing and exits with status 1 when something moved.
`mise run vm:up` runs this check when it starts the VM.
It prints the repair command when a node address or the DNS ports of a node moved.
`mise run harness:status` reports each stale rule.
The messages of the check name `build/<cluster>/facts.env`. When `POC_BUILD_ROOT` is set, that file lives under that directory.
`mise run harness:readdress` repairs the case where only the addresses moved and the clusters recovered.
It builds the images when they are old, publishes and applies the NetworkPolicies of `management`, runs `cell:up` of `management` and `dev-cp`, and refreshes the harness components of each live cell.
It runs each `cell:up` with no secret manager command, and it never approves a set.
A cell or `dev-cp` takes its own NetworkPolicies only in a signed set.
For a rule that stays there, the script prints `CELL=<cluster> mise run cell:hydrate && mise run bundle -- publish --target <cluster> --wait`.
A cell needs `POC_APPROVER` for this publish.
When `dev-cp` itself moved, its `cell:up` publishes a signed set that the Argo CD of `dev-cp` must sync through its own old API server rule.
This step can wait up to 900 seconds and fail. The script then prints the cause.
After the owner publishes a signed set, run `mise run harness:readdress` again. A run that finds no stale rule removes `build/status/readdress-moved.json`.
On 2026-12-04, the same steps, run by hand, repaired `management`. The script has no live run yet.

## How a change reaches the cell

1. Change a component under `components/`. After a change under `cmd/` or `internal/`, run `mise run images` first.
   Renders fail when the last image build is older than the Go sources.
2. Run `mise run cell:hydrate` to render every component into `build/<cluster>/bundles/`.
3. Run `CELL=<cluster> mise run cell:up` to publish the bundles. In a cluster with a signed state, this publishes a signed set, as [Signed bundle sets](#signed-bundle-sets) describes.
   Run `mise run cell:publish` only for `management`, or for a cluster with no signed state.
4. Argo CD syncs the changed bundles. Each Application pins its bundle by digest.

The bundle store keeps bundles on a persistent volume, so they survive a pod restart.

A harness component, for example `cell-identity`, reaches a cell only through `CELL=<cell> mise run cell:up`.
`cell:publish` does not push it. `cell:up` applies it with server-side apply and does not prune.
An object that leaves the bundle therefore stays in the cluster until you delete it.

A change under `internal/cellproxy` changes many images, because `cell-proxy`, `celld`, `envd` and the gateway use that package.
After `mise run images`, roll out every cluster that runs a changed image.
Run these commands in this order:

```sh
CELL=dev-cp mise run cell:up
CELL=management mise run cell:link
CELL=dev-cell-1 mise run cell:up
CELL=dev-cell-2 mise run cell:up
CELL=management mise run cell:up
mise run harness:status
```

The last `cell:up` rolls `central-view`, `telemetry-gateway`, `argocd-agent-principal` and `mesh-view-hub` in `management`. They keep old images without it.

`harness:status` fails for each pod that runs an image other than the one in `build/images.env`.
A collector export retry can fail it once, and it clears within 5 minutes.
`cell:verify` compares the live objects with the bundle.
It checks the field values, the objects of each kind that the bundle holds, and the field managers of those objects.
It does not report an extra object of a kind that the bundle does not hold.

Each image reaches its cluster through one command:

| Image | Runs in | Reaches the cluster through |
| --- | --- | --- |
| `netprobe` | Test pods of the gates and `cell:verify` probes in every cluster | `mise run gate:m1`, `mise run gate:m2` and `mise run cell:verify` |
| `cluster-jwt-server` | The init containers `install-plugin` and `stage`, and the containers `agent-ban` and `attest-gate`, of each SPIRE server pod in `dev-cp` | `CELL=dev-cp mise run cell:up`, through the `spire-server` bundle and Argo CD |
| `cluster-jwt-agent` | The init container of the `celld` pod in each cell | `CELL=<cell> mise run cell:up`, through the harness apply |
| `celld` | The `celld` container in each cell | `CELL=<cell> mise run cell:up`, through the harness apply |
| `attestprobe` | Test Jobs of `gate:m2` in `dev-cell-1`, and of `gate:m13` in `dev-cp` and both cells | `mise run gate:m2`, `mise run gate:m13` |
| `mgmtd` | StatefulSet `mgmtd` in `mgmt-system` of `management` | `CELL=management LINK_ONLY=mgmt-api mise run cell:link`, after `mise run images -- mgmtd` |
| `envd` | Deployment `envd` in `envd-system` of `dev-cp` | `CELL=dev-cp mise run cell:up`, through the harness apply |

`mise run images` builds every image and records their digests in `build/images.env`.
It replaces that file only when an image digest changes, so the time of the file moves only with a digest.
A run of every image that succeeds also touches `build/images.stamp`, and the Go source check compares the sources with that stamp.
A run of some images does not touch the stamp.
After an images build, roll out every component whose digest changed.
A change of `internal/bundle/allow.json` moved six digests in the live runs, so run `cell:up` for each cluster that runs one of them.
`cell:verify` fails when a running image differs from that file.
`mise run images` builds without VCS stamps, so a digest changes only when the sources of that image change.
A comment line in `build/images.env` records the commit of the build.
`mise run images -- <name>` keeps that line, unless the names cover every image.
`gate:m1` and `gate:m2` run `mise run images` first.
A new worktree has no build output. Before a live gate, copy `build/images.env` and each `build/<cluster>` directory from the checkout that set up the clusters.
The gate stops at once and prints the copy command when they are absent.
A new worktree also has no `.envrc.local`. Copy it from the same checkout, or set `POC_ENVRC_LOCAL` to its path.
`harness:up` and `secrets:connect` print this fix when the file is absent.
After a change under `cmd/` or `internal/`, run `cell:up` for `dev-cp` and for each cell before `cell:verify`.
`gate:m2` first compares the deployed images with `build/images.env`, and it prints the `cell:up` commands when they differ.

### Roll out a change to the spec format

A signed spec can gain a member, for example `closed`. An older image of a reader refuses the whole spec, so roll out in this order.
1. Build the images with `mise run images`.
2. Roll out every image that decodes the spec: `envd`, the cell controller, `cellgw` and `cluster-jwt-server`.
   Use `CELL=dev-cp mise run cell:up`, then `mise run hostsvc:serve -- restart` for the host service.
3. Roll out `mgmtd` last, with `mise run images -- mgmtd` and `CELL=management LINK_ONLY=mgmt-api mise run cell:link`.

`mise run hostsvc:serve -- restart` also restarts `mgmtd`, through the link `mgmt-api`, and renders the cell controller again.
When `mgmtd` must roll last, restart the host service last too.

After the first commit of the new `mgmtd`, an older `mgmtd` image cannot load its state. The way back is `mise run mgmt -- reset-state`.
New image digests change the bootstrap digest. Each open step then fails with `bootstrap_mismatch`.
Run `mise run portal -- retry --cell <cell>` for each open cell.

## Keys

Each SPIRE server in `dev-cp` gets its CA from its own intermediate CA, and one root CA signs each intermediate.
`dev-cp` runs two servers, `spire-server-0` and `spire-server-1`, so it has two intermediates.
The keys live in your secret manager. The External Secrets Operator in `dev-cp` copies them into Secret
`spire-upstream` in the namespace `spire-system`.
No script in this repository writes a key to a file. etcd in `dev-cp` still stores each Secret on the disk of the VM, with no encryption.

A remote key has three parts, `<item>/<section>/<field>`, and no part holds a `/` or white space.
A cluster reads each key from the remote key `<cluster>/<service>/<key>`.
The cluster is the item, the service is the section, and the key is the field.
Every script builds a remote key with `secret_name` in `scripts/lib.sh`.
The ExternalSecret `spire-upstream` reads these keys, with one pair for each ordinal `<n>` of `SPIRE_SERVER_REPLICAS`:

| Remote key | Secret key | Contents |
| --- | --- | --- |
| `dev-cp/spire-server-<n>/intermediate-key` | `intermediate-key-<n>` | The private key of the intermediate CA of `spire-server-<n>`, as one PEM block `EC PRIVATE KEY` |
| `dev-cp/spire-server-<n>/intermediate-cert` | `intermediate-cert-<n>` | The certificate of the intermediate CA of `spire-server-<n>` |
| `dev-cp/spire-server/root-cert` | `root-cert` | The certificate of the root CA |

The init container `stage` of each server pod copies only the pair of its own ordinal into a memory volume.
The server container never mounts the pair of the other server.

During a root rotation of `dev-cp`, `root-cert` holds both certificates. [Rotate the root of dev-cp](#rotate-the-root-of-dev-cp) describes the task.

Each provider of the operator maps the key at path `<cluster>/<service>/<key>` to its own structure.
The operator documentation for your provider says how it reads a remote key.

The SPIRE agents read the root certificate from ConfigMap `spire-trust-bundle`.

`mise run pki` prints PEM on standard output. `root` and `intermediate` print a bundle: the key, then the certificate.
`key` and `cert` read a bundle on standard input and print one part of it.
`trust-bundle` checks PEM certificates of a trust bundle and prints them again.
`info` reads one certificate and prints its subject key ID and expiry as JSON.
The steps below use placeholders in angle brackets.
Replace `<read>` and `<write>` with the read and write commands of your secret manager.
`<write> <dev-cp/spire-server/root-cert>` stores standard input at the place that this remote key names.
`<root-item>/<root-section>` is a placeholder for the place of the root CA in your secret manager.
The root CA has two fields there: `key` holds the private key, and `cert` holds the certificate.
`POC_ROOT_CA` in `.envrc.local` names `<root-item>/<root-section>`.
After a root rotation, `ROOT_CA` in `build/pki/root.env` names the active root, and it takes the place of `POC_ROOT_CA`.

The field `key` of the root CA holds the root private key.
Keep it in a vault that the cluster access token cannot read.
Then no cluster can read the root key.
Only the owner reads this key, and no unattended script or gate reads it.

A failed `mise run pki` prints one JSON error line and exits with a non-zero status.
Each step keeps the output in a shell variable, and `&&` runs a write only after success.
Because of this, an error line never reaches your secret manager.

1. Create the root CA, and store its key and certificate as two fields:

   ```sh
   root="$(mise run pki -- root)" &&
     printf '%s\n' "$root" | mise run pki -- key | <write> <root-item>/<root-section>/key &&
     printf '%s\n' "$root" | mise run pki -- cert | <write> <root-item>/<root-section>/cert
   unset root
   ```

2. Create one intermediate CA for each SPIRE server from the root key and certificate. Store the key and the certificate of each as separate fields:

   ```sh
   for n in 0 1; do
     inter="$({ <read> <root-item>/<root-section>/key; echo; <read> <root-item>/<root-section>/cert; } | mise run pki -- intermediate --days 30)" &&
       key="$(printf '%s\n' "$inter" | mise run pki -- key)" &&
       cert="$(printf '%s\n' "$inter" | mise run pki -- cert)" &&
       printf '%s\n' "$key" | <write> <dev-cp/spire-server-$n/intermediate-key> &&
       printf '%s\n' "$cert" | <write> <dev-cp/spire-server-$n/intermediate-cert> || break
   done
   unset inter key cert
   ```

3. Store the root certificate on its own:

   ```sh
   <read> <root-item>/<root-section>/cert | <write> <dev-cp/spire-server/root-cert>
   ```

4. Copy `.envrc.local.example` to `.envrc.local`, and replace each placeholder.
   Git ignores `.envrc.local`. direnv loads it through `.envrc` after `direnv allow`.
   `POC_SECRET_TOKEN_CMD` prints the read-only access token of one cluster. It gets the cluster name as `$1`.
   `POC_SECRET_STORE_PROVIDER` holds the provider blocks of the stores, as one JSON object with a key for each cluster that has a store.
   Only `dev-cp` has a store, so the object holds one key. A cluster has a store when its env file sets `SECRET_STORE_NAMESPACES`.
   The one-block form still works while exactly one cluster has a store. `harness:verify` then warns with `store_settings_legacy`.
   `POC_KMS_ITEM` names the item for the KMS keys. [Encryption at rest](#encryption-at-rest) describes it.
   The three other settings serve `pki:rotate-intermediate` only. Set `POC_ROOT_CA` to `<root-item>/<root-section>`.

5. Connect the operator in `dev-cp` to your secret manager:

   ```sh
   mise run secrets:connect
   ```

`secrets:connect` acts on `dev-cp` unless `CELL` names another cluster with a store.
Each cluster with a store has its own token and its own block in `POC_SECRET_STORE_PROVIDER`.
Only `dev-cp` has a store, so `management` and the cells hold no token.
It needs the operator in the cluster, so it first waits up to `SECRETS_CONNECT_ESO_WAIT` seconds for it.
The default is 300 seconds.
`cell:up` for `dev-cp` runs it when `POC_SECRET_TOKEN_CMD` is set and the store is not connected.
Otherwise run it in a second shell while `cell:up` waits.

The operator works only in the namespace in `SECRET_STORE_NAMESPACES` of `cells/dev-cp.env`, `spire-system`.
In that namespace, `secrets:connect` creates Secret `poc-secrets-token`.
It then applies SecretStore `poc-secrets` and waits until the store is Ready.
Last, it forces a sync of each ExternalSecret that uses the store.
It waits up to `SECRETS_CONNECT_SYNC_WAIT` seconds, 120 by default, until each target Secret exists.
An ExternalSecret that failed before the store existed would otherwise wait for its retry delay.
The token reaches `kubectl` through a pipe, and the script never prints it.
The Secret and the store live outside every bundle, so Argo CD never deletes them.
Run `secrets:connect` again after a change of the access token.
`cell:verify` in `dev-cp` checks that the store is Ready and that each ExternalSecret refreshed within twice its interval.

Each intermediate is valid for 30 days, and the root for one year.
The operator reads the keys again every hour.
`cell:verify` in `dev-cp` fails when an intermediate expires in 7 days or less, and it names the server.
The owner replaces the intermediates in one step. The task reads the root CA key, so no gate and no unattended script runs it.
`cell:verify` and `gate:m15` name this command 7 days before an intermediate expires. Run:

```sh
CELL=dev-cp mise run pki:rotate-intermediate
```

The task rotates the intermediate of each server, as `-- --all` does. Add `-- --server <n>` to rotate the intermediate of `spire-server-<n>` alone.

The task reads the root CA at `POC_ROOT_CA`, or at `ROOT_CA` in `build/pki/root.env`, through `POC_SECRET_READ_CMD`.
It stops when the root certificate is not one of the certificates in `dev-cp/spire-server/root-cert`.
Then pkigen signs a new intermediate, and the root key passes through pipes only.
The task writes `build/pki/intermediate-rotating` before its first write, and it removes the file after the last check.
A failure after the first write keeps the file, and the owner runs the task again.
`POC_SECRET_WRITE_CMD` stores the new key and certificate of each chosen server at its two remote keys of the table above.
The task then runs `secrets:connect`, and waits until Secret `spire-upstream` holds each new certificate.
Next, it restarts the chosen servers one at a time, and each pod is Ready before the next one stops.
After each restart, it checks that the active X.509 authority of that server has its new intermediate as its upstream authority.
Last, it restarts the harness Deployments, so that each agent attests again. This restart reads `build/dev-cp/bundles`, so run the task in the worktree that rendered the harness.
`PKI_ROTATE_CHECK_WAIT` bounds each wait in seconds. The default is 120.
`cell:verify` in `dev-cp` also fails when the active authority of a server does not chain to the intermediate of its ordinal in the Secret.
The root key stays in pipes, the new intermediate key stays in a shell variable and a pipe, and the task prints no key.
`PKI_INTERMEDIATE_DAYS` sets the validity of the new intermediate. The default is 30.
Use a write identity for this task, and not the read-only cluster token.

### Keys of the management plane

`management` holds no secret manager token, and its operator has no secret store.
The operator works only in `observability-system`, the namespace in `EXTERNAL_SECRETS_NAMESPACE` of `cells/management.env`.
It has no route to the internet.
It makes one Secret there: `grafana-admin`, from a `Password` generator. The operator can read and write every Secret in that namespace.

The SPIRE server in `management` makes its CA inside the cluster, with no upstream authority.
The CA is a self-signed root of the trust domain `mgmt.poc.internal`.
It lives 90 days, from `SPIRE_CA_TTL=2160h`.
SPIRE prepares a new root by itself after 60 days, and signs with it after 83 days.
`cell:verify` in `management` fails 7 days before day 60.
Run `mgmt:rotate-ca` before then.
The server keeps the CA key in the file `keys.json` on its data volume, the PersistentVolumeClaim `data-spire-server-0` in `spire-system`.
The key has no encryption on the disk of the VM.

A restart of the server loads the same key from the volume, so the root stays the same.
This applies to `CELL=management mise run cell:restart`, a node restart and a pod eviction.
Each copy of the root in another cluster then stays valid, and no other cluster needs a new render.
A new data volume gives a new root, for example after `cell:down` and `cell:up` of `management`.
Then each copy of the old root fails, so run `cell:up` again on each cluster that holds a copy.
`pki:rotate-intermediate` does not apply to `management`.

To replace the CA of `management`, run:

```sh
mise run mgmt:rotate-ca
```

Use it when someone may hold a copy of `keys.json`, or before SPIRE prepares a new root.
The task finds each copy of the root in the other clusters.
A copy is a ConfigMap with the key `root.crt` and the annotation `poc.internal/peer-root-sha256`.
The task also finds the trust bundle of each SPIRE agent sidecar of a link component in `management`, for example `spire-trust-bundle-argocd-agent-principal`.
A new pod of that workload attests with this bundle, so the bundle must hold the active root.
The task then runs these steps:

1. It prepares a new X.509 authority and a new JWT authority. The bundle then holds the old and the new root.
2. It runs `cell:up` on each other cluster that holds a copy, and `cell:link` in `management` for its own copies. Then it waits until each copy equals the bundle.
3. It activates the new authorities. New SVIDs chain to the new root, and each copy holds it.
4. It taints the old authorities, so the agents replace their SVIDs. After `MGMT_ROTATE_TAINT_WAIT` seconds, 120 by default, it revokes them.
5. It runs the refresh of step 2 again, and waits until each copy holds only the new root.

`MGMT_ROTATE_WAIT` bounds each wait for the copies in seconds. The default is 900.
The old key stays in `keys.json` until SPIRE prepares a new authority in its place.
No copy trusts its root after step 5.

A run can stop in step 5, after the revoke, for example when a `cell:up` fails or a wait ends.
Then the bundle holds only the new root, and a copy can still hold the old root. `cell:verify` and `harness:status` fail on that copy.
Do not roll back, because the old authorities are revoked.
Fix the cause, then run `mise run mgmt:rotate-ca` again.
The task sees the new root active, the old authorities revoked and a copy with an old root.
It then runs only the refresh of step 5, and it prepares no new authority.
The last line says "NO NEW CA", and the task exits with status 3, so that no one reads the run as a rotation.
Run the task once more to rotate the CA.
A run on a healthy `management`, where each copy equals the bundle, starts a new rotation.
`cell:down` and `cell:up` of `management` remain the last resort, because they also delete the datastore.

### Keys of mgmtd and the host service

The signing key of `mgmtd` is an Ed25519 key.
It rests in the file `ed25519.key` on the volume of `mgmtd-0`, with mode 0400.
No Secret holds it, and only `mgmtd-0` mounts the volume. The disk of the VM does not encrypt the file.
`mgmtd` publishes the public key as ConfigMap `mgmt-signing-pub`.
The render of `dev-cp` copies that key into ConfigMap `mgmt-spec-key` for `envd`, and into `record_public_keys` of the SPIRE server.
`cell:verify` checks that the three copies agree.
A restart of `mgmtd-0` keeps the key.
A rebuild of `management` makes a new key and an empty state.
Then `envd` refuses the specs until you render `dev-cp` again, and each cell binds again.
On 2026-11-13 the rebuild drill took 13 minutes from `cell:down` of `management` until both cells were bound.
The last link of the drill ended after 16 minutes.
`mise run mgmt -- rotate-signing-key` replaces the key as a break-glass action. The runbook describes it.

The host service makes a TLS key in memory at each start, and its certificate lives 90 days.
ConfigMap `hostsvc-pin` holds the PEM certificate, and `mgmtd` trusts only that certificate.
`mise run hostsvc:serve -- status` reports `expires_soon` 14 days before the end, and `harness:status` then exits 1.
Run `mise run hostsvc:serve -- restart` to make a new certificate and pin it.

The host service checks its client too.
It accepts only a client with the SVID `spiffe://mgmt.poc.internal/api` that chains to the live root of `management`.
A client with another SVID, another root or no certificate gets a TLS alert.
The service keeps a cache of each key answer for 60 seconds, and it runs at most 2 lookups at once.
After `mgmt:rotate-ca`, the task restarts the service so that it reads the new root.

## Move a live dev-cp to the scoped operator

A `dev-cp` from before the scoped External Secrets Operator runs the cluster-wide operator and ClusterSecretStore `poc-secrets`.
`cell:verify` then fails its store and operator checks.
Run the one migration command, with the settings of `secrets:connect` in place:

```sh
mise run eso:migrate
mise run harness:status
```

First, the task annotates Namespace `spire-system` with `Prune=false,Delete=false`, and it reads the annotation back.
No bundle of the old Application holds the namespace any more. Without the guard, Argo CD can delete it, with the SPIRE server and its datastore.
The task then publishes the bundles, waits for the scoped controller, and runs `secrets:connect`.
It checks the UIDs of the namespace and the datastore volume, the store, the operator permissions and the SPIRE server.
Last, it deletes the token copy in `external-secrets`, ClusterSecretStore `poc-secrets` and its CRD.
A run on a migrated cluster only checks and cleans up.
On a failure after the annotation, the task prints the rollback commands.

## Layout

| Path | Contents |
| --- | --- |
| `cells/` | `common.env` holds upstream versions. `<cluster>.env` holds the name, trust domain and bundle store port |
| `harness/` | The topology of the five clusters |
| `bootstrap/` | The root Application, applied once |
| `components/` | One directory for each bundle |
| `scripts/` | The scripts behind the mise tasks |
| `vendor/` | Reviewed upstream files: the Argo CD install, the Istio charts and the External Secrets Operator chart |
| `docs/design/` | Design documents |

## Look at the cell

The cell runs the Argo CD core install, which has no UI. `mise run cell:ui` serves the UI
from your Mac at <http://localhost:8080> and reads the cluster through your kubeconfig.
It needs no login, and it stops when you press Ctrl-C.
The UI lists every Application of the cell.
The local server writes a signing key into `argocd-secret` in the cluster. The script removes the key when you stop the UI. After a killed run, use `mise run cell:ui:clean`.

```sh
mise run cell:ui
kubectl --context kind-dev-cell-1 -n argocd get applications
kubectl --context kind-dev-cell-1 -n observability-system logs statefulset/otel-collector
```

## Remove the cell

```sh
CELL=dev-cell-1 mise run cell:down
mise run harness:down
```

`cell:down` deletes one cluster. `harness:down` deletes all five.
