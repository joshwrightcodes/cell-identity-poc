package lib

import (
	sha "crypto/sha256"
	"encoding/hex"

	"cell.poc.internal/config/cue/schema"
)

// #Registry holds the objects that a view component (central-view, telemetry-gateway, mesh-view-hub) renders for
// the cell registry of its cell-proxy server, as components/lib/registry.sh does. mgmtd publishes ConfigMap
// cell-registry into the namespace of the view, with the label poc.internal/made-by=mgmtd, and cell-proxy refuses a
// registry that another key signed. registry_wait, which waits for that ConfigMap after the apply, reads the live
// cluster, so it stays in registry.sh.
//
// Inputs: namespace, the namespace of the view; values, the facts of the component (facts.value).
// Outputs:
//   - need: the fact mgmt-signing-pub (#MgmtSigningKey).
//   - sha256: the hex SHA-256 of signer.pub. A render copies it to its pod template under the annotation
//     poc.internal/registry-signer-sha256, so a new signing key restarts the server pods.
//   - signer: ConfigMap registry-signer of registry_signer_configmap. Key signer.pub holds the public key of mgmtd
//     in the form of signers.pub in the registry: the standard base64 and a newline.
//   - publisher: Role cell-registry-publish and its RoleBinding for the ServiceAccount mgmtd in mgmt-system, of
//     registry_publisher_rbac. Create cannot name the object, and get and update name only cell-registry.
//   - objects: signer, then publisher.
//
//	let reg = lib.#Registry & {namespace: "observability-system", values: facts.value}
//	facts: need: "telemetry-gateway": reg.need
#Registry: {
	namespace: schema.#DNSLabel
	values:    {...}

	let key = #MgmtSigningKey & {"values": values}
	need: key.need
	let pub = key.pub + "\n"
	sha256: hex.Encode(sha.Sum256(pub))

	signer: {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:        "registry-signer"
			"namespace": namespace
			annotations: "poc.internal/registry-signer-sha256": sha256
		}
		data: "signer.pub": pub
	}
	publisher: [
		{
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "Role"
			metadata:   {name: "cell-registry-publish", "namespace": namespace}
			rules: [
				{apiGroups: [""], resources: ["configmaps"], verbs: ["create"]},
				{apiGroups: [""], resources: ["configmaps"], resourceNames: ["cell-registry"], verbs: ["get", "update"]},
			]
		},
		{
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "RoleBinding"
			metadata:   {name: "cell-registry-publish", "namespace": namespace}
			roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "cell-registry-publish"}
			subjects:   [{kind: "ServiceAccount", name: "mgmtd", namespace: "mgmt-system"}]
		},
	]
	objects: [signer, publisher[0], publisher[1]]
}
