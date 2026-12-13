package scripts

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// unackedOf returns the cells that have not acknowledged the held set of the class: the words of unacked-<class>.txt in the state of the
// fake mgmtd.
func unackedOf(dir, class string) []string {
	b, _ := os.ReadFile(filepath.Join(dir, "unacked-"+class+".txt"))
	if f := strings.Fields(string(b)); len(f) > 0 {
		return f
	}
	return []string{}
}

// fakeAdopted runs when the fake mgmtd adopts a set. The cells in the file cells then owe an acknowledgement for ack-delay reads of
// the key sets, as cells that sync after the record reaches them. An adopted mgmt-keys set that drops the signing key and holds the staged
// key makes the staged key the signing key, as the plane does at the third recovery signature.
func fakeAdopted(dir, class string, env []byte) {
	if cells, err := os.ReadFile(filepath.Join(dir, "cells")); err == nil && len(strings.Fields(string(cells))) > 0 {
		_ = os.WriteFile(filepath.Join(dir, "unacked-"+class+".txt"), cells, 0o644)
		ksSetNumber(dir, "ack-gets", max(1, ksNumber(dir, "ack-delay")))
	}
	if class != keyset.ClassMgmtKeys {
		return
	}
	h, _, err := keyset.Parse(env)
	next, nerr := os.ReadFile(filepath.Join(dir, "next-key"))
	seed, kerr := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil || nerr != nil || kerr != nil {
		return
	}
	cur := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	staged := ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey)
	has := func(pub ed25519.PublicKey) bool {
		return slices.ContainsFunc(keyset.MgmtKeys(h), func(k ed25519.PublicKey) bool { return k.Equal(pub) })
	}
	if !has(cur) && has(staged) {
		_ = os.WriteFile(filepath.Join(dir, "key"), next, 0o600)
		_ = os.Remove(filepath.Join(dir, "next-key"))
	}
}

// fakeRotateKey answers `rotate-key --stage|--commit|--emergency` of a plane that holds a mgmt-keys set, as internal/mgmt/rotate.go
// does. A stage proposes the planned set with both keys. A commit needs the adopted set with the staged key and each acknowledgement,
// switches the key and proposes the retire set, signed by the new key. An emergency rotation stages a key and proposes the quorum set
// with that key alone, and the key changes when the quorum adopts it.
func fakeRotateKey(dir string, out io.Writer, args []string, held func(string) (keyset.Held, bool), mgmtKey ed25519.PrivateKey, put func(prefix, class string, env []byte)) int {
	mode := ""
	if len(args) > 0 {
		mode = args[0]
	}
	cur, ok := held(keyset.ClassMgmtKeys)
	if !ok {
		return fakeKeysetsFail(out, "no mgmt-keys set is held")
	}
	b64 := func(k ed25519.PrivateKey) string {
		return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	}
	entry := func(k ed25519.PrivateKey) keyset.Key {
		pub := k.Public().(ed25519.PublicKey)
		return keyset.Key{ID: keyset.MgmtKeyID(pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)}
	}
	setOf := func(keys ...ed25519.PrivateKey) keyset.Set {
		s := keyset.Set{Class: keyset.ClassMgmtKeys, Env: cur.Set.Env, Version: keyset.Version{Epoch: cur.Set.Version.Epoch, Counter: cur.Set.Version.Counter + 1}, PreviousSHA256: cur.PayloadSHA256}
		for _, k := range keys {
			s.Keys = append(s.Keys, entry(k))
		}
		slices.SortFunc(s.Keys, func(a, b keyset.Key) int { return strings.Compare(a.ID, b.ID) })
		return s
	}
	staged := func() (ed25519.PrivateKey, bool) {
		seed, err := os.ReadFile(filepath.Join(dir, "next-key"))
		if err != nil {
			return nil, false
		}
		return ed25519.NewKeyFromSeed(seed), true
	}
	stage := func() ed25519.PrivateKey {
		if k, ok := staged(); ok {
			return k
		}
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		_ = os.WriteFile(filepath.Join(dir, "next-key"), k.Seed(), 0o600)
		return k
	}
	answer := func(m map[string]any, env []byte) int {
		if env != nil {
			m["keyset"] = json.RawMessage(env)
		}
		b, _ := json.Marshal(m)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	}
	epoch := max(1, ksNumber(dir, "epoch"))
	switch mode {
	case "--stage":
		if names := unackedOf(dir, keyset.ClassMgmtKeys); len(names) > 0 {
			return fakeKeysetsFail(out, "not_acknowledged "+strings.Join(names, ","))
		}
		next := stage()
		env, err := keyset.Sign(setOf(mgmtKey, next), "mgmtd", mgmtKey)
		if err != nil {
			return fakeKeysetsFail(out, "keyset_invalid shape")
		}
		put("pending-", keyset.ClassMgmtKeys, env)
		_ = os.WriteFile(filepath.Join(dir, "mode-"+keyset.ClassMgmtKeys), []byte("planned"), 0o644)
		return answer(map[string]any{"next.pub": b64(next), "staged": true, "seq": 1}, env)
	case "--commit":
		next, ok := staged()
		if !ok {
			return fakeKeysetsFail(out, "not_staged")
		}
		if !slices.ContainsFunc(keyset.MgmtKeys(cur), func(k ed25519.PublicKey) bool { return k.Equal(next.Public()) }) {
			return fakeKeysetsFail(out, "keyset_invalid not_adopted")
		}
		if names := unackedOf(dir, keyset.ClassMgmtKeys); len(names) > 0 {
			return fakeKeysetsFail(out, "not_acknowledged "+strings.Join(names, ","))
		}
		_ = os.WriteFile(filepath.Join(dir, "key"), next.Seed(), 0o600)
		_ = os.Remove(filepath.Join(dir, "next-key"))
		env, err := keyset.Sign(setOf(next), "mgmtd", next)
		if err != nil {
			return fakeKeysetsFail(out, "keyset_invalid shape")
		}
		put("pending-", keyset.ClassMgmtKeys, env)
		_ = os.WriteFile(filepath.Join(dir, "mode-"+keyset.ClassMgmtKeys), []byte("planned"), 0o644)
		return answer(map[string]any{"spec.pub": b64(next), "signed": map[string]any{"epoch": epoch, "counter": 1}, "seq": 2}, env)
	case "", "--emergency":
		if _, err := os.Stat(filepath.Join(dir, "signing-blocked")); err == nil {
			return fakeKeysetsFail(out, "signing_key_not_in_set")
		}
		next := stage()
		env, err := keyset.Sign(setOf(next), "mgmtd", mgmtKey)
		if err != nil {
			return fakeKeysetsFail(out, "keyset_invalid shape")
		}
		put("pending-", keyset.ClassMgmtKeys, env)
		_ = os.WriteFile(filepath.Join(dir, "mode-"+keyset.ClassMgmtKeys), []byte("quorum"), 0o644)
		return answer(map[string]any{"next.pub": b64(next), "staged": true, "emergency": true, "seq": 3}, env)
	}
	return fakeKeysetsFail(out, "unexpected mgmt call")
}
