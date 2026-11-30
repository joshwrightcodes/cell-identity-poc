package approve

import (
	"encoding/json"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

func TestClassNeed(t *testing.T) {
	classes := map[string]string{"apps-sample": "app", "apps-two": "app", "cell-identity": "platform", "argocd": "platform"}
	classOf := func(n string) string { return classes[n] }
	comp := func(name, digest string) bundle.Component {
		return bundle.Component{Name: name, Digest: digest, Namespace: "ns", Wave: 3}
	}
	set := func(cs ...bundle.Component) bundle.Set { return bundle.Set{Components: cs} }
	with := func(c bundle.Component, f func(*bundle.Component)) bundle.Component {
		f(&c)
		return c
	}
	baseComps := []bundle.Component{
		comp("apps-sample", "d1"),
		with(comp("cell-identity", "p1"), func(c *bundle.Component) {
			c.IgnoreDifferences = json.RawMessage(`[{"group":"","kind":"Service","name":"x","namespace":"ns","jsonPointers":["/spec/a"]}]`)
		}),
	}
	base := SpecDigests(baseComps)
	same := func(i int) bundle.Component { return baseComps[i] }
	for _, r := range []struct {
		name string
		set  bundle.Set
		base map[string]string
		want string
	}{
		{"no_base", set(same(0)), nil, RolePlatform},
		{"app_only", set(comp("apps-sample", "d2"), same(1)), base, ""},
		{"platform_changed", set(same(0), with(same(1), func(c *bundle.Component) { c.Digest = "p2" })), base, RolePlatform},
		{"namespace_changed", set(same(0), with(same(1), func(c *bundle.Component) { c.Namespace = "other" })), base, RolePlatform},
		{"wave_changed", set(same(0), with(same(1), func(c *bundle.Component) { c.Wave = 9 })), base, RolePlatform},
		{"ignore_changed", set(same(0), with(same(1), func(c *bundle.Component) {
			c.IgnoreDifferences = json.RawMessage(`[{"group":"","kind":"Service","name":"x","namespace":"ns","jsonPointers":["/spec"]}]`)
		})), base, RolePlatform},
		{"ignore_removed", set(same(0), with(same(1), func(c *bundle.Component) { c.IgnoreDifferences = nil })), base, RolePlatform},
		{"empty_base_entry", set(same(0), same(1)), map[string]string{"apps-sample": SpecDigest(same(0)), "cell-identity": ""}, RolePlatform},
		{"platform_removed", set(same(0)), base, RolePlatform},
		{"app_added", set(same(0), comp("apps-two", "x"), same(1)), base, ""},
		{"app_namespace_changed", set(with(same(0), func(c *bundle.Component) { c.Namespace = "other" }), same(1)), base, ""},
		{"nothing_changed", set(same(0), same(1)), base, ""},
		{"app_removed", set(same(1)), base, ""},
		{"unknown_component", set(same(0), comp("mystery", "m"), same(1)), base, RolePlatform},
		{"platform_added", set(same(0), comp("argocd", "a"), same(1)), base, RolePlatform},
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
