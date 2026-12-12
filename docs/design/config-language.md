# Config language for cluster provisioning

Status: CUE chosen, and every component ported (see "The port", at the end). This note compares config languages
that could replace the bash that renders the Argo CD set and the bundles of each cluster. It records what the
spike built and measured, which language it recommends, and how the port to CUE works.

## Problem

Today one cluster renders through five layers of text:

- `harness/topology.yaml` names the sets of each cluster.
- `scripts/lib.sh` turns the sets into bash arrays of `<component>:<wave>:<namespace>`.
- `cells/*.env` hold every setting as a string.
- Each `components/<name>/render.sh` reads live state through bash helpers (`kubectl exec`, kind, hostsvc,
  `build/<cluster>/facts.env`) and prints YAML with heredocs, `yq` and `sed`.
- `scripts/hydrate.sh` replaces `@CELL_NAME@` tokens, and `scripts/publish.sh` writes the root Application
  (with a heredoc for the open role, with `bundle.ComposeRoot` for cell and cp).

Nothing types a setting. A rule such as "the SVID lifetime is at most a sixth of the CA lifetime" lives in a
render script, or is missing. The in-flight branches add to the bash: #32 adds `components/lib/keysets.sh`
(232 lines) and 143 lines to `lib.sh`, and #33 adds 264 lines to `lib.sh` and 702 to `allow.json`.

The in-cluster appliers (`celld`, `envd`, `mgmtd`) run `bundle.ComposeRoot` and the policy of
`internal/bundle/allow.json` themselves. A config language can only produce their inputs, never replace them.

## Requirements

From the interview, in order:

1. Validation and types, with the full upstream Kubernetes and CRD schemas.
2. Readable for people who do not know the language.
3. Little new toolchain.
4. Render performance.

Also:

- The language does the I/O, so a render reads its own live facts.
- Evaluation runs inside Go (`bundlectl`), not as a separate CLI.
- Helm charts are templated, then imported. The language does not run Helm.
- Security and determinism come first.

## Model

The spike splits the config into the three layers asked for:

| Layer | Content | CUE | Pkl |
| --- | --- | --- | --- |
| 1. Bootstrap | the kind cluster, the components that `cell:up` applies itself, the root Application | `layers/bootstrap` | `layers/bootstrap` |
| 2. Base cell | the 11 base components with their waves, `network-policy` | `layers/base` | `layers/base` |
| 3. Platform | the sets of each role (components, harness, link), `spire-server` | `layers/platform` | `layers/platform` |

`clusters` holds the settings of the five clusters, typed by `schema`. `render` is the entry point for one
cluster, and it returns `bootstrap`, `set`, `harness`, `link`, `bundles` and `checks`.

### Facts

The language stays pure. It asks Go for facts by name, and Go serves only the names of an allow-list
(`internal/render/facts`):

| Fact | Class | Shape |
| --- | --- | --- |
| `cluster/<c>` | info | string map (API server, service and DNS addresses, node addresses) |
| `live-cells` | info | strings |
| `keytest/<c>` | info | strings |
| `mgmt-signing-pub` | security | string |
| `operator-keys/<c>` | security | strings |
| `image/<repo>` | security | string map (`ref`, `sha256`) |

- The recorder fetches each fact once per render, canonicalises it, and records it in
  `facts.lock.json` (sorted, with a `sha256:` digest).
- `--facts lock` renders from the lock alone, with the same bytes and no cluster.
- Before a render writes, `facts.Gate` compares each security fact with the last lock. A changed key or image
  digest stops the render until `--accept <fact>` names it.
- The lock digest belongs in the signed set. The spike writes the lock, but does not yet add the digest to the set.

CUE asks in stages: Go fills `facts.value` and evaluates again until `facts.need` names no new fact. Each stage
is fetched in parallel. A fact that depends on another one, such as `keytest/<c>` for each live cell, waits a
stage. Pkl reads lazily with `read("fact:<name>")`, one read at a time. Either way, management reads only
`cluster/management` (`TestManagementReadsNoCellFacts`).

### Output

Go, not the language, writes every byte (`internal/render`):

- `render.YAML` prints objects with sorted keys.
- `render.Finalise` prints the YAML documents that a config marks `$yaml:` inside ConfigMap data. It also
  computes the config checksum that a pod template marks `$checksum:<ns>/<name>,...`.

Without that, CUE and Pkl printed different YAML inside `spire-entries`, with other key order and list indent,
and so different checksums. With it, both backends give the same bytes for all five clusters
(`TestBackendsAgree`).

## What the spike built

- Reference outputs of `render.sh` from the stub harness of `test/render` (`config/testdata/reference`).
- Both languages port all three layers, `network-policy` and `spire-server`.
- `bundlectl render --backend cue|pkl --target <t> --facts live|lock|<fixture> [--accept ...]` writes
  `bundles/`, `set.json`, `bootstrap.json` and `facts.lock.json` under `build/<t>/render`, and swaps the
  directory in whole.
- Tests in `internal/render`, run for each backend:
  - `TestBundlesMatchRenderScripts`: the bundles match `render.sh` object by object. `server.conf` is
    byte-identical.
  - `TestSetsMatchTopology`: the set, harness and link match `topology.yaml`, the `lib.sh` arrays and each
    `application.yaml`, and `ComposeRoot` accepts the cell and cp sets.
  - `TestRenderRefusesKeytestTraces`, `TestReplayIsByteIdentical`, `TestManagementReadsNoCellFacts`.
  - `TestBackendsAgree`: both backends give the same bytes and read the same facts.
  - `TestEmbeddedFilesMatchComponents`: CUE embeds only files of its module, and Pkl reads only below its root,
    so each config holds a copy of `server.conf` and `controller-manager.yaml`, checked against the original.
- `deps-check.sh`: only `bundlectl` may compile `cuelang.org/go` or `pkl-go`, and only the two backend packages
  may import them.

The Pkl tests and benchmarks run only with `SPIKE_PKL=1` and `pkl` on PATH. `mise.toml` does not pin `pkl`.

Not built:

- The other components.
- `allow.json` generated from the config with a drift check.
- The lock digest in the signed set.
- `facts.Live`, which wraps the existing bash helpers, has not run against clusters.

## Measurements

The renders use the fixture facts, on 4 vCPU (Xeon 2.3 GHz), 10 runs, `go test -bench`. "Cold" means a new
backend for each render, as one `bundlectl render` does. "Warm" means one backend for every render, as one
hydrate of all clusters would.

| Render | management | dev-cp | dev-cell-1 |
| --- | --- | --- | --- |
| CUE cold | 167 ms, 51 MB alloc | 183 ms, 67 MB | 121 ms, 41 MB |
| CUE warm | 96 ms, 32 MB | 133 ms, 48 MB | 72 ms, 22 MB |
| Pkl cold | 76 ms | 80 ms | 32 ms |
| Pkl warm | 59 ms | 76 ms | 17 ms |
| `render.sh`, both components, stub facts | about 400 ms | about 400 ms | about 200 ms |

- The Pkl numbers count only the Go side (1–2 MB). The `pkl` process is measured with the whole command below.
- CUE needs 2 fact stages for management and dev-cell-1, and 3 for dev-cp. Pkl reads 1 fact for management and
  7 for dev-cp.
- Whole `bundlectl render` command (wall time, peak RSS of the largest process):
  - CUE: management 162 ms, 59 MiB; dev-cp 216 ms, 65 MiB.
  - Pkl: management 80 ms, 61 MiB; dev-cp 86 ms, 63 MiB.
- The `bundlectl` binary grows from 15.9 MB to 34.1 MB, almost all of it CUE. The `pkl` binary is 92 MB more.
- Config size: CUE 1,284 lines, Pkl 1,248, against about 770 lines of `render.sh` and templates for the two
  components, plus the arrays and helpers of `lib.sh`.

Every option renders faster than the live reads it waits for. Performance does not decide between them.

## Findings

### CUE v0.18

For:

- It runs in process as a Go library: no extra binary, no subprocess and no file reads outside the module.
  `@embed` reads only module files.
- Full upstream types today: `cue get go` against `k8s.io/api v0.37.1`, and `cue get crd` for the Argo CD
  Application, ExternalSecret and ClusterStaticEntry CRDs. Both tools ship with CUE.
- Constraints are values, so a rule such as `svidAtMostCAOverSix` sits next to the field it constrains.
- `cue import` keeps comments, which makes a migration from YAML cheaper.
- Fact stages fetch in parallel.

Against:

- Silent failures:
  - A check in a hidden field or a `let` never runs unless an output references it.
  - `x != _|_` is false for any error, so a guard swallows a failed check. The spike puts every check under an
    exported `checks` field, with no guard.
  - `||` does not short-circuit, so `len(l) == 0 || l[0] == x` fails out of range.
- Collisions: a `let` name collides with a nested field of the same name, and an import name collides with a
  field.
- Churn: v0.18 makes the postfix alias syntax `[string]~(Name,_):` the only form, and removes list `+` for
  `list.Concat`.
- Error messages name paths and conflicts, but readers new to unification find them hard.
- Adding `cuelang.org/go` to `go.mod` upgrades shared modules for every binary: `go-digest`, `pflag`,
  `yaml/v3` and `oauth2`.
- `go tool cue` does not work here. `go tool` reads `vendor/` as Go vendoring and ignores
  `-mod=readonly`. `go run cuelang.org/go/cmd/cue` works.

### Pkl 0.33.1 with pkl-go v0.14.0

For:

- Classes, defaults and amends read like ordinary code, so it is the most readable of the options for people
  outside the team.
- Its errors are the best of the options: power-assert diagrams with values, and a stack through the amends.
- It reads lazily, so a render reads only the facts that its output uses.
- It is the fastest here: the native `pkl` binary starts in milliseconds.

Against:

- A second toolchain: a 92 MB native binary in `mise.toml`. Release 0.33.1 publishes no checksum file, so the
  pin has to record a digest that someone computed.
- pkl-go talks to that binary over a pipe. That is a subprocess for every render process, and a protocol
  boundary for the fact reader.
- pkl-k8s 1.5.0 covers Kubernetes up to 1.35, and the PoC runs 1.37.
- Typed CRDs need the `pkl-pantry` generator. Running it here was refused, because it is unreviewed third-party
  code, so the spike hand-wrote the three CRD classes. Under the vendor rule, the generator needs a review
  first.
- `pkg.pkl-lang.org` was not reachable here, so pkl-k8s is a local dependency cloned at a pinned commit.
  Normal use resolves packages over HTTPS with checksums in `PklProject.deps.json`.
- pkl-go bug: `EvaluatorManager.NewProjectEvaluator` starts a new evaluator from `pkl` on PATH, not from its
  manager. The backend loads the project itself.
- Gotchas:
  - Inside `metadata { name = name }`, the right side is the property itself, not the parameter, which ended in
    a stack overflow.
  - A `local` in a for-generator body is not allowed.
  - Classes are closed unless marked `open`.
  - A constraint may call only `const` functions.
  - pkl-k8s fixes `apiVersion` and `kind` inside `volumeClaimTemplates`. A renderer converter removes them,
    because Argo CD would otherwise show the StatefulSet out of sync.
- Reads are sequential.

### Not spiked

- **Jsonnet**: no types and no schemas, so it fails requirement 1. go-jsonnet embeds well and is fast.
- **KCL**: schemas, constraints and Kubernetes models. Its Go API (`kcl-go`) wraps a Rust core through cgo or
  a plugin binary, so it brings a native toolchain like Pkl does, with a smaller community.
- **Timoni**: CUE modules distributed as OCI artifacts. It also applies to clusters, which overlaps with the
  signed bundle path (`celld`, `envd`) that must stay the only applier.
- **Holos**: CUE plus a Go platform layer that renders Helm and kustomize. It overlaps with `hydrate.sh` and
  `publish.sh`, and would replace their structure instead of fitting into `bundlectl`.
- **Plain Go**: the strongest types (the `k8s.io/api` structs) and no new toolchain. Config written as Go
  structs is the hardest to read for people outside Go, and every change of a setting is a code change.

## Recommendation

CUE, embedded in `bundlectl`, with the facts model of this spike.

- Requirements 1 and 3 decide it. CUE is the only option with full upstream schemas at Kubernetes 1.37 from
  its own tools, and it adds no binary, subprocess or package registry. All of its I/O goes through the fact
  allow-list in Go.
- Determinism and security follow from the same in-process evaluation: no environment, no file reads outside
  the module, and no network. Pkl reaches the same result only through evaluator settings around a separate
  process.
- Pkl wins on readability and errors, and is the runner-up. Choose it instead if people outside the team will
  edit the config often, and accept the second toolchain, the pkl-k8s lag and a reviewed CRD generator.
- Performance does not decide: every option renders well under the time of its live reads.

Rules that make CUE safe here:

1. Every check sits under the exported `checks` field of its component. No `!= _|_` guards around checks.
   `cuerender` validates the whole value, hidden fields included.
2. Go prints the bytes (`render.YAML`, `render.Finalise`). The config never hashes or prints YAML itself.
3. Only `facts` names reach Go, and security facts are gated against the lock.
4. Each component port keeps a parity test against `render.sh` until its `render.sh` is deleted.

## Migration

1. Land this backend and `bundlectl render`, with `hydrate.sh` unchanged. CI renders both and diffs them.
2. Port the sets (layers 2 and 3) and the settings of `cells/*.env` first. Generate the `lib.sh` arrays and
   `topology.yaml` from the config while bash still reads them, then delete the arrays.
3. Port the components one at a time, starting with those that read facts (`spire-server`, `network-policy`,
   then the key sets of #32). Each port deletes its `render.sh`.
4. Generate `allow.json` from the component types, with a drift check in `deps-check` style, so #33's 702 lines
   come from the config.
5. Put the digest of `facts.lock.json` into the signed set, so an approver sees which facts a set was rendered
   from.
6. Replace the heredoc root of the open role with layer 1, so all three roles build their root from one
   description.

Land the language before #32 and #33 grow `lib.sh` further, or port their additions as the first components.

## The port

The Pkl backend is gone. Every component renders from CUE, and `scripts/hydrate.sh` uses that render. The
`render.sh` scripts and kustomizations stay as the parity oracle until a later change deletes them.

### Layout

- `cue.mod/` sits at the repository root, module `cell.poc.internal@v0`. CUE refuses `@embed` of a parent
  directory, so each component's CUE lives next to its files: `components/<name>/<package>.cue`, where the
  package is the name without dashes, defines `#Component: schema.#Render & {...}`.
- `config/cue/schema` types the settings and the component contract (`#Render`). `config/cue/clusters` holds the
  settings of `cells/*.env`. `config/cue/layers` holds layers 1 to 3. `config/cue/render` is the host: it fills
  each component with `cluster`, `clusters`, `common` and `facts.value`, and exports the bundles, the needs and
  the checks.
- `config/cue/lib` ports the shared helpers of `components/lib`: the SPIRE agent sidecar, peer roots, the
  addresses of `facts.env`, node addresses, ko images, live cells, the `mgmtd` and operator keys, the bundle
  guard and app list, the host service pin, the registry and the harness label.
- `config/cue/policy` is the allow-list of signed bundle sets. Its role components come from the layers and the
  sets of the clusters of each role.

### Upstream charts and kustomizations

"Template, then import": `components/<name>/upstream.sh` prints the vendored chart or kustomization with fixed
inputs, and `mise run config:upstream` writes it to `components/<name>/upstream.yaml`, which the component embeds
as text and parses with `schema.#Upstream`. A value that differs by cluster goes in as a token (`@NAME@`) that the
component replaces. A render runs no Helm and no kustomize. `TestUpstreamCurrent` (and
`mise run config:upstream:check`) fails when an `upstream.yaml` is stale, for example after a chart bump.

### Generated and checked files

| File | Source | Check |
| --- | --- | --- |
| `internal/bundle/allow.json` | `config/cue/policy`, written by `mise run config:policy` | `TestPolicyMatchesAllowJSON`, `mise run config:policy:check` |
| `cells/*.env` | `config/cue/clusters` (`env` of `config/cue/render`) | `TestSettingsMatchEnv` |
| the arrays of `scripts/lib.sh`, `harness/topology.yaml` | `config/cue/layers` | `TestSetsMatchTopology` |
| `components/<name>/upstream.yaml` | `components/<name>/upstream.sh` | `TestUpstreamCurrent` |
| `config/cue/apps/registry.cue`, `harness/apps.yaml`, and `allow.json` again | `apps/*/app.cue`, written by `mise run config:apps` | `TestAppsFilesCurrent`, `mise run config:apps:check` |

The env files and the arrays keep their comments and stay hand-edited for now, because the scripts read them; the
tests make the CUE config and the files agree.

### Hydrate

`hydrate.sh` renders the components that CUE ports in one `bundlectl render --facts live --gate=false --only
<components>`, and the rest through `render.sh` or kustomize. `HYDRATE_ENGINE=scripts` renders everything the old
way. `--gate=false` skips the lock gate, because the rotations change security facts on purpose. The freshness
check of `scripts/bundle.sh` counts `config/cue`, `cue.mod`, `internal/render`, `apps/` and `harness/apps.yaml` as inputs.

`render.Finalise` prints the YAML markers, fills the `$checksum:` annotations from the final objects, and refuses
a bundle that still holds a hydrate token (`@NAME@`), as hydrate does.

### Parity

- `TestPortParity` (test/render) runs `hydrate.sh` with `HYDRATE_ENGINE=scripts` under the stub host commands for
  each cluster, renders CUE with the live fact readers under the same stubs, and compares every ported bundle
  object by object. Checksum annotations are masked, documents in ConfigMap and Secret data are compared parsed,
  and object order is ignored. `PORT_ONLY` and `PORT_CLUSTERS` narrow it, and `PORT_REFERENCE_WRITE=1` writes
  `config/testdata/reference`.
- `TestBundlesMatchRenderScripts` (internal/render) compares with those references from the fixture facts,
  without running hydrate.
- `TestHydrateRendersThroughCUE` runs `hydrate.sh` with both engines and compares the bundles.

### Measurements of the port

With all 26 components, one render from the fixture facts on 4 vCPU (`BenchmarkCUEWarm`, `BenchmarkCUECold`):

| Cluster | Warm | Cold | Allocated | Rounds |
| --- | --- | --- | --- | --- |
| management | 4.2 s | 4.8 s | 1.6 GB | 3 |
| dev-cp | 4.5 s | 4.6 s | 1.5 GB | 3 |
| dev-cell-1 | 2.6 s | 3.1 s | 1.0 GB | 2 |

CUE unification takes about half the CPU and the YAML parse of the upstream files about a fifth. The upstream
files of `argocd` (2 MB) and `external-secrets` (1 MB) dominate. A component that embeds a large upstream makes
its parse wait for a fact, so the host skips it in the early rounds. A hydrate with the render scripts takes about
as long under the stubs, and longer against the clusters, where every script reads its facts again. The next
gains are to parse each upstream file once per build instead of once per round, and to fill `target`, `only` and
the facts in one step.

### Apps

An app is one spec, `apps/<name>/app.cue`, in the standard of `config/cue/app` (`apps/README.md` is the guide). It
takes one of two forms, and may mix them:
- `workloads`: our own code. An image, a port and callers per workload. The standard writes the service account,
  a hardened Deployment, the Service and the AuthorizationPolicy.
- `objects`: third-party software, as it comes, usually through `upstream.sh` and `schema.#Upstream`. The standard
  puts each namespaced object in the namespace of the app.

`kind` picks the class:
- `tenant`: the app class, project `cell-app`, cells only. Workload kinds only, every pod in the mesh, no egress, no
  telemetry. The class may not hold policies, so the `mesh-policy` component renders the AuthorizationPolicies of a
  tenant from its callers. The app team declares who may call, and the platform writes the policy.
- `platform`: the platform class of the role. The app holds its own policies.

`placement` names the clusters: `roles`, `clusters` and `exclude`, among the clusters that run the base cell. It
defaults to none, so a new app renders nowhere until it says where.

`mise run config:apps` writes three files:
- the registry of `config/cue/apps`, an import of each app;
- `harness/apps.yaml`, the apps of each cluster;
- `allow.json`.

`config/cue/apps` resolves the placement: `on` gives the apps of each cluster. The render host appends them to the
set and passes them to every component as the input `apps`. From there:
- `namespaces` adds the namespace.
- `network-policy` adds the default policies and a `workloads` policy. A caller in another namespace is admitted
  on the port of the workload only.
- `mesh-policy` adds deny-all and the policies of a tenant.
- `observability-system` scrapes the Envoy metrics and takes the OTLP of an app with telemetry.
- `config/cue/policy` puts each app in the class of its kind for each role that runs it, and the namespaces of a
  tenant in the app class.
- The AppProjects of `argocd` follow the allow-list too: `policy.#AppProjects` derives them as
  `bundle.ExpectedAppProjectSpec` does (`TestAppProjectsMatchEngine`). So `argocd` no longer takes them from
  `bundlectl projects` at `config:upstream` time.

`apps-demo` is a platform app of the standard, listed in the base set, and keeps its parity with the oracle. The
spec of each app runs its checks in `config/cue/apps` too, so a broken app that no cluster runs still fails
`config:apps`.

The tests run on fixture apps, which an overlay puts in place of `apps/` and the registry:
- `TestAppsPlacement`.
- `TestAppBundlesPassTheEngine`: the Rego checks of the bundle engine and `ComposeRoot`, with the derived
  allow-list, and a refusal from the allow-list without the apps.
- `TestAppPolicies`.
- `TestAppChecks`: one broken spec for each rule.
- `TestAppDefaultPlacementIsNone`.

The parity tests render without apps (`RENDER_APPS=0`, `NoApps`, `--apps=false`), because the scripts know none.
`HYDRATE_ENGINE=scripts` refuses a cluster that runs apps.

Limits:
- All tenants share the app class and its project, so the allow-list does not keep one tenant out of the
  namespace of another. One class and project per tenant needs a change to `bundle.ExpectedAppProjectSpec` and to
  the guard `argocd-cell-project`.
- A caller outside the apps, such as a platform namespace, gets no egress rule from the standard.
- `view.meshNamespaces` (Kiali) and `COLLECTOR_SENDERS` in `cells/*.env` do not list the apps. The components read
  the apps directly, but the env files stay hand-edited until they are generated.
- The standard costs about 0.6 s and 0.3 GB per render, with no app placed. On the same machine, the warm render of
  `dev-cell-1` went from 3.0 s and 1.0 GB to 3.6 s and 1.3 GB. Each component pays a share, so it is a fixed cost of
  the larger config, not one hot spot.
- Adding an app changes `allow.json`. The references in `config/testdata/reference` hold the guard and the
  Role of `envd`, which read it, so `PORT_REFERENCE_WRITE=1` brings them up to date.

### Not done yet

- Delete the `render.sh` scripts and kustomizations, and move the tests of `test/render` that drive them to the CUE
  render.
- Generate `cells/*.env` and the `lib.sh` arrays from the config instead of checking them.
- Build the root of the open role from layer 1 (`publish.sh` still writes it with a heredoc), and put the digest
  of `facts.lock.json` into the signed set.
- `argocd-agent` reads the bundles of the last hydrate (fact `bundle-objects/<cell>`), as `render.sh` did; take
  them from the render itself.
- `facts.Live` has run only under the stubs, not against the clusters. The first `cell:hydrate` on the PoC is the
  real test; `HYDRATE_ENGINE=scripts` is the way back.
- A few components copy small pieces (the default-deny and DNS policies) that could move to `config/cue/lib`.
