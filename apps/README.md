# Apps

Each directory here is one app: `apps/<name>/app.cue`. The spec follows the standard in `config/cue/app`, and one
command does the rest:

```sh
mise run config:apps
```

It writes three files, and `TestAppsFilesCurrent` fails when one of them is stale:

- `config/cue/apps/registry.cue`: the import of each app.
- `harness/apps.yaml`: the apps of each cluster, which `scripts/lib.sh` adds after the component sets.
- `internal/bundle/allow.json`: the allow-list of signed sets, with each app in its class.

An app needs no other edit. The render derives everything else from the spec: the bundle of the app, its namespace,
its network and mesh policies, its scrape targets, its Argo CD Application and the AppProjects of `argocd`.

## Our code: workloads

```cue
package shop

import "cell.poc.internal/config/cue/app"

App: app.#App & {
	placement: roles: ["cell"]
	workloads: {
		web: {
			image: "registry.example/shop/web@sha256:<digest>"
			port:  8080
			callers: ["edge-proxy/proxy"]
		}
		api: {
			image: "registry.example/shop/api@sha256:<digest>"
			port:  9090
			callers: ["web"]
		}
	}
}
```

The package name is the directory name without dashes. Each workload gets:

- a service account;
- a Deployment that runs as a non-root user, with a read-only root file system, no capabilities and the
  RuntimeDefault seccomp profile;
- a Service on port 80 when it has a port;
- an AuthorizationPolicy that lets only its callers in.

A caller is a workload of the same app, or `<namespace>/<service account>`. Every other request is denied.

Optional fields of a workload:

| Field | Default | Meaning |
| --- | --- | --- |
| `replicas` | `1` | |
| `servicePort` | `80` | The port of the Service |
| `uid`, `gid` | `65532` | The pod user and group |
| `command`, `args` | the image's | |
| `env` | none | A map of names to values |
| `readyPath` | none | HTTP readiness probe on the port |
| `tmp` | `false` | Mounts an empty directory on `/tmp` |
| `resources` | requests 50m CPU and 64Mi memory | `limits` is optional |
| `mesh` | `true` | `false` keeps the pod out of the mesh, for platform apps only |
| `containerName` | the workload name | |

## Third-party software: objects

Give the manifests as they come in `objects`. Each namespaced object goes into the namespace of the app.

To vendor a chart or a kustomization:
1. Put `upstream.sh` next to `app.cue`. `mise run config:upstream` writes its output to `upstream.yaml`.
2. Parse that file with `schema.#Upstream`.
3. Write an `allow` entry for each set of pods that takes calls:

```cue
@extern(embed)

package proxy

import (
	"cell.poc.internal/config/cue/app"
	"cell.poc.internal/config/cue/schema"
)

_upstream: _ @embed(file="upstream.yaml", type=text)

App: app.#App & {
	kind: "platform"
	placement: clusters: ["dev-cell-1"]
	objects: (schema.#Upstream & {text: _upstream, tokens: {}}).objects
	allow: server: {selector: "app.kubernetes.io/name": "server", callers: ["shop/web"], ports: [8443]}
}
```

## Kind

| | `tenant` (default) | `platform` |
| --- | --- | --- |
| Class and Argo CD project | `app`, project `cell-app` | `platform` or `cp-platform`, project `cell` |
| Kinds in the bundle | ConfigMap, Secret, ServiceAccount, Service, Deployment | any kind that the platform class allows |
| Its AuthorizationPolicies | in the bundle of `mesh-policy` | in its own bundle |
| Sidecar opt-out, `egress`, `telemetry` | refused | allowed |
| Clusters | cells only | any cluster with the base cell |

## Placement

An app runs nowhere until its placement names a cluster. A cluster runs the app when all of these hold:
- it runs the base cell;
- its role is in `roles`, or its name is in `clusters`;
- its name is not in `exclude`.

```cue
placement: roles: ["cell"]                                       // every cell
placement: clusters: ["dev-cell-1"]                              // one cluster
placement: {roles: ["cell", "cp"], exclude: ["dev-cell-2"]}      // all but one
```

## Other fields of the app

| Field | Default | Meaning |
| --- | --- | --- |
| `namespace` | the name | A namespace of its own; the render refuses one that a cluster owns already |
| `wave` | `10` | The sync wave of the Argo CD Application |
| `mesh` | `true` | The namespace is in the mesh |
| `egress` | `false` | Lets the pods reach the egress gateway on 443 |
| `telemetry` | `false` | Lets the pods send OTLP to the collector |
| `ignoreDifferences` | none | Extra fields of the Argo CD Application |

The render stops, naming the broken rule, in each of these cases:
- an image is not pinned by digest;
- a caller is unknown;
- a tenant breaks a rule of its class;
- a placement names a cluster that does not exist;
- two apps share a namespace.

`HYDRATE_ENGINE=scripts` renders no app. It refuses a cluster that runs apps unless `RENDER_APPS=0` is set.
