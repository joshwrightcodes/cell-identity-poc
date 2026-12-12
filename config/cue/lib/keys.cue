package lib

import "list"

// The standard base64 of 32 bytes: an Ed25519 public key, as operator_key_valid in components/lib/operator-key.sh
// and mgmt_signing_pub in components/lib/mgmt-key.sh check it.
#PublicKey: =~"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$"

// #LiveCells keeps the cells of a list that exist now (fact live-cells, live_cells in components/lib/live-cells.sh):
// a cluster of the topology with the cell-identity set, whose kind cluster exists and whose node has an address.
// With no cell in the list it reads nothing, so a cluster with no agent cell reads no live state.
//
// Inputs: cells, the cells that the component cares about, in order (for example cluster.spire.agentCells); values.
// Outputs: need; live, the cells of the list that are live, in the order of the list; any, whether live holds one.
//
//	let lc = lib.#LiveCells & {cells: s.agentCells, values: facts.value}
//	facts: need: "spire-server": lc.need
//	// A need that depends on lc.live goes under a label of its own (stage 2).
#LiveCells: {
	cells:  [...string]
	values: {...}
	need:   [if len(cells) > 0 {"live-cells"}]
	live:   [...string]
	if len(cells) == 0 {live: []}
	if len(cells) > 0 {live: [for c in cells if list.Contains(values["live-cells"], c) {c}]}
	any: len(live) > 0
}

// #MgmtSigningKey is the public signing key of mgmtd (fact mgmt-signing-pub, mgmt_signing_pub in
// components/lib/mgmt-key.sh), and with next: true also the key that mgmtd has staged for its next rotation (fact
// mgmt-signing-next-pub, "" when none). The readers check both keys against mgmtd and the pin of dev-cp.
//
// Inputs: values; next (default false). Outputs: need; pub; nextPub ("" when none, or without next); keys, pub and
// then nextPub when set, as a cell pins them.
//
//	let mk = lib.#MgmtSigningKey & {values: facts.value, next: true}
#MgmtSigningKey: {
	values:  {...}
	next:    bool | *false
	need:    list.Concat([["mgmt-signing-pub"], [if next {"mgmt-signing-next-pub"}]])
	pub:     values["mgmt-signing-pub"] & #PublicKey
	nextPub: *"" | #PublicKey
	if next {nextPub: values["mgmt-signing-next-pub"]}
	keys: list.Concat([[pub], [if nextPub != "" {nextPub}]])
}

// #OperatorKeys are the operator public keys for a render of a cluster (operator_pub_keys in
// components/lib/operator-key.sh): spec.pub of ConfigMap mgmt-system/operator-pub in management, then next.pub during
// a rotation. The reader refuses a change of the keys that the pins of the cluster hold, unless the operator
// accepts it while connected.
//
// Inputs: cluster; values; pins: "plane" (default: the pins envd, gateway and server, fact operator-keys/<cluster>)
// or "mgmtd" (the pin of mgmtd, fact operator-keys-mgmtd/<cluster>, for the mgmt-api render).
// Outputs: need; keys, one or two keys.
//
//	let ok = lib.#OperatorKeys & {cluster: cluster.name, values: facts.value}
#OperatorKeys: {
	cluster: string
	values:  {...}
	pins:    *"plane" | "mgmtd"
	let name = {plane: "operator-keys/\(cluster)", mgmtd: "operator-keys-mgmtd/\(cluster)"}[pins]
	need: [name]
	keys: [#PublicKey] | [#PublicKey, #PublicKey]
	keys: values[name]
}
