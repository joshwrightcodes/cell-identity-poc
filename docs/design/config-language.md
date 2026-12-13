# Config language for cluster provisioning

Status: spike. This note compares config languages that could replace the bash that renders the Argo CD set
and the bundles of each cluster. It records what the spike on this branch built and measured, and recommends
one language.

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
    so each config holds a copy of `server.conf`, `controller-manager.yaml` and `datastore.yaml`, checked against the original.
- `deps-check.sh`: only `bundlectl` may compile `cuelang.org/go` or `pkl-go`, and only the two backend packages
  may import them.

The Pkl tests and benchmarks run only with `SPIKE_PKL=1` and `pkl` on PATH. `mise.toml` pins `pkl`, and CI runs them.

Not built:

- The other components.
- `allow.json` generated from the component types. Pkl adds only the apps to a base file, with a drift check.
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

## Apps in Pkl

This section covers the Pkl version of the app standard. It has the same model as the CUE version, so the two can be
compared. An app is one file, `apps/<name>/app.pkl`, and `apps/README.md` is the guide.

| Part | File |
| --- | --- |
| The standard: workloads, objects, kind, placement | `config/pkl/app/App.pkl` |
| The apps of each cluster, and the rules across apps | `config/pkl/apps/Apps.pkl` |
| The allow-list without apps | `config/pkl/policy/base.json` |
| The allow-list with apps | `config/pkl/policy/Policy.pkl` |
| Ports that an app changes | `namespaces`, `mesh-policy` and `apps-demo` in `config/pkl/layers/base` |

`apps-demo` is an app of the standard, and it matches its kustomization object by object.

Differences from the CUE version:

| | CUE | Pkl |
| --- | --- | --- |
| Find the apps | a generated registry, one import for each app | `import*("../../../apps/*/app.pkl")` |
| Generated files | registry, `harness/apps.yaml`, `allow.json` | `allow.json` |
| The standard and the registry rules | 374 lines | 308 lines |
| Go for the registry | 161 lines | none |
| Fixture `shop`, fixture `edge-proxy` | 22 and 18 lines | 19 and 7 lines |
| A broken rule | a conflict at the path of the check | a message, then the line of `app.pkl` |
| File reads | `@embed`, only in the module | `read`, limited by the evaluator settings in Go |
| Test trees | an overlay in memory | a copy of `config/pkl` for each tree |
| Kubernetes types | 1.37 | 1.35, from `pkl-k8s` |
| Argo CD AppProjects | from the config | from `bundlectl projects`, which reads `allow.json` |
| Reaches a cluster | yes, through `hydrate.sh` | no |

`harness/apps.yaml` exists for `hydrate.sh`, so an adoption of Pkl needs an equivalent of it.

Two fixture apps add 3 to 5 ms to a render: from 42 to 47 ms for `dev-cell-1`, and from 55 to 58 ms for `dev-cp`.
Each number is the median of 5 cold `bundlectl render` runs on an Apple M5 Pro on 2026-12-14. Do not compare them with the
table in "Measurements", which comes from another machine.

A constraint cannot read the property that it guards, because that read evaluates the constraint again. The render then
ends in a stack overflow. The caller check of `App.pkl` takes the names of the workloads as an argument for this reason.

Not built:

- The path from `hydrate.sh`, `lib.sh` and `verify.sh` to this render.
- The port of `observability-system`. The collector does not scrape the Envoy metrics of an app, and it does not admit
  the OTLP traffic of an app with `telemetry`.
- The port of the other components, which the CUE migration has.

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
