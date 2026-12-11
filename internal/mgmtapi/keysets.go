package mgmtapi

import "encoding/json"

// KeysetsInit is the body of the key set init call. Genesis holds the genesis envelope of each
// class, and Pop the proof of possession of each recovery key.
type KeysetsInit struct {
	Genesis map[string]json.RawMessage `json:"genesis"`
	Pop     []json.RawMessage          `json:"pop"`
}

// KeysetSign is the body of the key set sign call: one signature over the pending set.
type KeysetSign struct {
	Signature []byte `json:"signature"`
}
