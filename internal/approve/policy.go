package approve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const classApp = "app"

// SpecDigest returns the digest of the whole component: its name, wave, namespace, content digest and
// ignoreDifferences. Every one of these fields goes into the root, so a change of any of them changes
// what Argo CD does with the component.
func SpecDigest(c bundle.Component) string {
	b, err := json.Marshal(c)
	if err != nil {
		// A component holds only strings, an int and valid JSON, so this does not happen. An empty
		// digest differs from every base entry, so the rule fails closed.
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SpecDigests maps the component names of cs to their spec digests, which is the form of a class
// base.
func SpecDigests(cs []bundle.Component) map[string]string {
	m := make(map[string]string, len(cs))
	for _, c := range cs {
		m[c.Name] = SpecDigest(c)
	}
	return m
}

// ClassNeed returns the role that the changes of set need: RolePlatform, or the empty string for
// any role. base maps the component names of the class base to their spec digests (SpecDigests). A
// component is changed when its spec digest differs from the base, when it is new, or when it left.
// The rule fails closed: a changed component of any class but app, a component with an unknown
// class, and an empty base need RolePlatform.
func ClassNeed(set bundle.Set, base map[string]string, classOf func(string) string) string {
	if len(base) == 0 {
		return RolePlatform
	}
	changed := func(name string) bool { return classOf(name) != classApp }
	seen := make(map[string]bool, len(set.Components))
	for _, c := range set.Components {
		seen[c.Name] = true
		if d, ok := base[c.Name]; (!ok || d == "" || d != SpecDigest(c)) && changed(c.Name) {
			return RolePlatform
		}
	}
	for name := range base {
		if !seen[name] && changed(name) {
			return RolePlatform
		}
	}
	return ""
}

// FloorCheck compares a set version with the held floor and the floor of the predicate. A set below
// the held floor gives reason version_old and detail floor. A floor above the set version gives
// reason payload_invalid and detail floor. Otherwise both are empty. The held-floor check comes
// first.
func FloorCheck(set, held, floor bundle.Version) (reason, detail string) {
	switch {
	case set.Compare(held) < 0:
		return op.ReasonVersionOld, DetailFloor
	case floor.Compare(set) > 0:
		return op.ReasonPayloadInvalid, DetailFloor
	}
	return "", ""
}
