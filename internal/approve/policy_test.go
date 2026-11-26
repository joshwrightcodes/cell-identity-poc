package approve

import (
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

func TestClassNeed(t *testing.T) {
	classes := map[string]string{"apps-sample": "app", "apps-two": "app", "cell-identity": "platform", "argocd": "platform"}
	classOf := func(n string) string { return classes[n] }
	set := func(kv ...string) bundle.Set {
		s := bundle.Set{}
		for i := 0; i < len(kv); i += 2 {
			s.Components = append(s.Components, bundle.Component{Name: kv[i], Digest: kv[i+1]})
		}
		return s
	}
	base := map[string]string{"apps-sample": "d1", "cell-identity": "p1"}
	for _, r := range []struct {
		name string
		set  bundle.Set
		base map[string]string
		want string
	}{
		{"no_base", set("apps-sample", "d1"), nil, RolePlatform},
		{"app_only", set("apps-sample", "d2", "cell-identity", "p1"), base, ""},
		{"platform_changed", set("apps-sample", "d1", "cell-identity", "p2"), base, RolePlatform},
		{"platform_removed", set("apps-sample", "d1"), base, RolePlatform},
		{"app_added", set("apps-sample", "d1", "apps-two", "x", "cell-identity", "p1"), base, ""},
		{"nothing_changed", set("apps-sample", "d1", "cell-identity", "p1"), base, ""},
		{"app_removed", set("cell-identity", "p1"), base, ""},
		{"unknown_component", set("apps-sample", "d1", "mystery", "m", "cell-identity", "p1"), base, RolePlatform},
		{"platform_added", set("apps-sample", "d1", "argocd", "a", "cell-identity", "p1"), base, RolePlatform},
	} {
		t.Run(r.name, func(t *testing.T) {
			if got := ClassNeed(r.set, r.base, classOf); got != r.want {
				t.Errorf("got %q, want %q", got, r.want)
			}
		})
	}
}

func TestFloorRules(t *testing.T) {
	v := func(e, c uint64) bundle.Version { return bundle.Version{Epoch: e, Counter: c} }
	for _, r := range []struct {
		name             string
		set, held, floor bundle.Version
		reason, detail   string
	}{
		{"equal", v(1, 5), v(1, 5), v(1, 5), "", ""},
		{"above", v(1, 6), v(1, 5), v(1, 6), "", ""},
		{"zero_floor", v(1, 1), bundle.Version{}, bundle.Version{}, "", ""},
		{"below_counter", v(1, 4), v(1, 5), bundle.Version{}, op.ReasonVersionOld, "floor"},
		{"below_epoch", v(1, 9), v(2, 1), bundle.Version{}, op.ReasonVersionOld, "floor"},
		{"floor_above_set", v(1, 6), v(1, 5), v(1, 7), op.ReasonPayloadInvalid, "floor"},
		{"floor_epoch_above", v(1, 6), v(1, 5), v(2, 1), op.ReasonPayloadInvalid, "floor"},
		{"both_held_first", v(1, 4), v(1, 5), v(1, 9), op.ReasonVersionOld, "floor"},
	} {
		t.Run(r.name, func(t *testing.T) {
			reason, detail := FloorCheck(r.set, r.held, r.floor)
			if reason != r.reason || detail != r.detail {
				t.Errorf("got %q %q", reason, detail)
			}
		})
	}
}
