package approve

import (
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const classApp = "app"

// ClassNeed returns the role that the changes of set need: RolePlatform, or the empty string for
// any role. base maps the component names of the class base to their digests. A component is
// changed when its digest differs from the base, when it is new, or when it left. The rule fails
// closed: a changed component of any class but app, a component with an unknown class, and an empty
// base need RolePlatform.
func ClassNeed(set bundle.Set, base map[string]string, classOf func(string) string) string {
	if len(base) == 0 {
		return RolePlatform
	}
	changed := func(name string) bool { return classOf(name) != classApp }
	seen := make(map[string]bool, len(set.Components))
	for _, c := range set.Components {
		seen[c.Name] = true
		if d, ok := base[c.Name]; (!ok || d != c.Digest) && changed(c.Name) {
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
