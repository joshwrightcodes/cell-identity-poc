package render

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
)

var classOfRole = map[string]string{"cell": "platform", "cp": "cp-platform"}

// TestClusterContentPinsMatchRenders checks the content digest of each listed ClusterRole and webhook
// configuration against the render of every cell and cp cluster. A failure prints the new digest. To refresh
// a pin after an upstream chart update, run this test and copy the printed digest into allow.json.
func TestClusterContentPinsMatchRenders(t *testing.T) {
	t.Parallel()
	p := bundle.DefaultPolicy()
	for _, cr := range renderAll(t) {
		role := roleOf[cr.name]
		if role == "open" {
			continue
		}
		pinned := map[string]string{}
		for _, e := range p.Classes[classOfRole[role]].ClusterObjects {
			if e.ContentSHA256 != "" {
				pinned[e.Kind+"/"+e.Name] = e.ContentSHA256
			}
		}
		seen := map[string]bool{}
		for _, c := range cr.components {
			if c.kind != "bundle" {
				continue
			}
			for _, o := range c.objs {
				got, err := bundle.ContentDigest(o)
				if err != nil || got == "" {
					continue
				}
				key := fmt.Sprint(o["kind"], "/", lookupOr(o, "metadata", "name"))
				seen[key] = true
				if want, ok := pinned[key]; !ok || want != got {
					t.Errorf("%s: %s has content digest %s, allow.json pins %q", cr.name, key, got, want)
				}
			}
		}
		for key := range pinned {
			// The ClusterRole of the API server metrics has no render yet.
			if !seen[key] && key != "ClusterRole/otel-collector-apiserver-metrics" {
				t.Errorf("%s: allow.json pins %s, which no bundle renders", cr.name, key)
			}
		}
	}
}

// TestWidenedClusterObjectsRefused widens a real ClusterRole and a real webhook configuration and expects the
// engine to refuse each copy with cluster_content, while the real object passes.
func TestWidenedClusterObjectsRefused(t *testing.T) {
	t.Parallel()
	type widen struct {
		component, kind, name string
		edit                  func(o map[string]any)
	}
	cases := map[string]widen{
		"extra rule": {"observability-system", "ClusterRole", "otel-collector", func(o map[string]any) {
			o["rules"] = append(o["rules"].([]any), map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"}})
		}},
		"wider verbs": {"observability-system", "ClusterRole", "otel-collector", func(o map[string]any) {
			o["rules"].([]any)[0].(map[string]any)["resources"] = []any{"*"}
		}},
		"wider namespace selector": {"istiod", "MutatingWebhookConfiguration", "istio-sidecar-injector", func(o map[string]any) {
			o["webhooks"].([]any)[0].(map[string]any)["namespaceSelector"] = map[string]any{}
		}},
		"failure policy": {"istiod", "MutatingWebhookConfiguration", "istio-sidecar-injector", func(o map[string]any) {
			o["webhooks"].([]any)[0].(map[string]any)["failurePolicy"] = "Ignore"
		}},
		"wider rules": {"istiod", "ValidatingWebhookConfiguration", "istio-validator-istio-system", func(o map[string]any) {
			o["webhooks"].([]any)[0].(map[string]any)["rules"] = []any{map[string]any{"apiGroups": []any{"*"}, "apiVersions": []any{"*"}, "operations": []any{"*"}, "resources": []any{"*"}}}
		}},
	}
	for _, cr := range renderAll(t) {
		role := roleOf[cr.name]
		if role != "cell" && role != "cp" {
			continue
		}
		checker, err := bundleapply.NewChecker(role, bundle.DefaultPolicy(), harnessRefs(harnessPolicies(cr)))
		if err != nil {
			t.Fatal(err)
		}
		for name, w := range cases {
			t.Run(cr.name+"/"+name, func(t *testing.T) {
				var comp *component
				for _, c := range cr.components {
					if c.name == w.component && c.kind == "bundle" {
						comp = c
					}
				}
				objs, err := bundle.DecodeManifests([]byte(comp.raw), bundle.MaxObjects)
				if err != nil {
					t.Fatal(err)
				}
				var target map[string]any
				for _, o := range objs {
					if o["kind"] == w.kind && lookupOr(o, "metadata", "name") == w.name {
						target = o
					}
				}
				if target == nil {
					t.Fatalf("%s holds no %s %s", w.component, w.kind, w.name)
				}
				check := func() error {
					canon, err := bundle.Canonical([]map[string]any{target})
					if err != nil {
						t.Fatal(err)
					}
					decoded, err := bundleapply.DecodeCanonical(canon, bundle.MaxObjects)
					if err != nil {
						t.Fatal(err)
					}
					return checker.Check(context.Background(), w.component, decoded)
				}
				if err := check(); err != nil {
					t.Fatalf("the real object is refused: %v", err)
				}
				w.edit(target)
				var r *bundleapply.Refusal
				if err := check(); !errors.As(err, &r) || r.Detail != "cluster_content" {
					t.Errorf("the widened copy gives %v, want cluster_content", err)
				}
			})
		}
	}
}
