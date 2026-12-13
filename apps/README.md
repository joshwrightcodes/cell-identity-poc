# Apps

Each directory here is one app: `apps/<name>/app.pkl`. The spec amends the standard in `config/pkl/app/App.pkl`.
The render finds the file by itself, so there is no registry to edit. One command updates the allow-list:

```sh
mise run config:policy
```

It writes `internal/bundle/allow.json`, with each app in its class. `TestAllowListCurrent` fails when the file is stale.

The render derives everything else from the spec:

- the bundle of the app;
- its namespace;
- its network and mesh policies;
- its Argo CD Application.

Status: only `bundlectl render --backend pkl` reads this directory. `scripts/hydrate.sh` does not, so an app does not
reach a cluster yet. See "Apps in Pkl" in `docs/design/config-language.md`.

## Our code: workloads

```pkl
amends "../../config/pkl/app/App.pkl"

placement { roles { "cell" } }

workloads {
  ["web"] {
    image = "registry.example/shop/web@sha256:<digest>"
    port = 8080
    callers { "edge-proxy/proxy" }
  }
  ["api"] {
    image = "registry.example/shop/api@sha256:<digest>"
    port = 9090
    callers { "web" }
  }
}
```

Each workload gets:

- a service account;
- a Deployment that runs as a non-root user, with a read-only root file system, no capabilities and the
  `RuntimeDefault` seccomp profile;
- a Service on port 80 when it has a port;
- an AuthorizationPolicy that lets only its callers in.

A caller is a workload of the same app, or `<namespace>/<service account>`. The mesh denies every other request.

Optional fields of a workload:

| Field | Default | Meaning |
| --- | --- | --- |
| `replicas` | `1` | The number of pods |
| `servicePort` | `80` | The port of the Service |
| `uid`, `gid` | `65532` | The pod user and group |
| `command`, `args` | those of the image | The command line |
| `env` | none | A map of names to values |
| `readyPath` | none | The path of an HTTP readiness probe on the port |
| `tmp` | `false` | Mounts an empty directory on `/tmp` |
| `resources` | requests of 50m CPU and 64Mi memory | The requests and limits |
| `mesh` | `true` | `false` keeps the pod out of the mesh, for platform apps only |
| `containerName` | the workload name | The name of the container |

## Third-party software: objects

Give the manifests as they come in `objects`. Each namespaced object goes into the namespace of the app.
Write an `allow` entry for each set of pods that takes calls:

```pkl
amends "../../config/pkl/app/App.pkl"

kind = "platform"
placement { clusters { "dev-cell-1" } }
objects = upstream(read("upstream.yaml"), Map())
allow {
  ["server"] {
    selector { ["app.kubernetes.io/name"] = "server" }
    callers { "shop/web" }
    ports { 8443 }
  }
}
```

The second argument of `upstream` maps tokens in the file to values, for example `Map("@PORT@", "8443")`.

A platform app with cluster RBAC, webhooks or admission policies also needs a reviewed entry in `clusterObjects` of
`config/pkl/policy/base.json`. The bundle engine refuses the app without it.

## Kind

| | `tenant` (default) | `platform` |
| --- | --- | --- |
| Class and Argo CD project | `app`, project `cell-app` | `platform` or `cp-platform`, project `cell` |
| Kinds in the bundle | ConfigMap, Secret, ServiceAccount, Service, Deployment | each kind that the platform class allows |
| Its AuthorizationPolicies | in the bundle of `mesh-policy` | in its own bundle |
| Sidecar opt-out, `egress`, `telemetry` | refused | allowed |
| Clusters | cells only | each cluster with the base cell |

## Placement

An app runs nowhere until its placement names a cluster. A cluster runs the app when all of these are true:

- it runs the base cell;
- its role is in `roles`, or its name is in `clusters`;
- its name is not in `exclude`.

```pkl
placement { roles { "cell" } }                                   // each cell
placement { clusters { "dev-cell-1" } }                          // one cluster
placement { roles { "cell"; "cp" }; exclude { "dev-cell-2" } }   // all but one
```

## Other fields of the app

| Field | Default | Meaning |
| --- | --- | --- |
| `namespace` | the name | A namespace of its own. The render refuses one that a cluster owns already |
| `wave` | `10` | The sync wave of the Argo CD Application |
| `mesh` | `true` | The namespace is in the mesh |
| `egress` | `false` | Lets the pods reach the egress gateway on 443 |
| `telemetry` | `false` | Lets the pods send OTLP to the collector |
| `ignoreDifferences` | none | Extra fields of the Argo CD Application |

The render stops and names the rule in each of these cases, also for an app with no placement:

- an image has no digest;
- a caller is unknown;
- a tenant breaks a rule of its class;
- a placement names a cluster that does not exist;
- two apps share a namespace;
- an app reads a file outside `apps/` and `config/pkl/`, an environment variable or a URL.
