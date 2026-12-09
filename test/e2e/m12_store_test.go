//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	m12ScopeNamespace = "spire-system"
	m12ScopeOwn       = "spire-upstream"
	m12ScopeWindow    = 60 * time.Second
)

// TestM12StoreScope, in dev-cp (gate check 5): the store of dev-cp reads its own items and no other. For each remote key in POC_SECRET_SCOPE_PROBES, an
// ExternalSecret of spire-system gets no target Secret and stays not Ready for 60 seconds, and spire-upstream stays Ready. The test skips while the list is
// empty, which is until the owner step. It logs the count of the probes and never a key, an error of the store or a message of a provider.
func TestM12StoreScope(t *testing.T) {
	probes := m12ScopeProbes(os.Getenv("POC_SECRET_SCOPE_PROBES"))
	if len(probes) == 0 {
		t.Skip("owner step pending: Task 23")
	}
	count := len(probes)
	t.Log(m12ScopeLog(count))
	const cluster = cpClusterName
	scrub := func(err error) string { return m12Scrub(m12Short(err), probes...) }

	out, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "externalsecret", m12ScopeOwn, "-o", "jsonpath={.spec.secretStoreRef.kind} {.spec.secretStoreRef.name}")
	storeRef := strings.Fields(out)
	if err != nil || len(storeRef) != 2 {
		t.Fatalf("read the store of the ExternalSecret %s: %d fields, %v", m12ScopeOwn, len(storeRef), err)
	}
	run := randomHex(t, 3)
	ctrlKey, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "externalsecret", m12ScopeOwn, "-o", "jsonpath={.spec.data[0].remoteRef.key}")
	if err != nil || strings.TrimSpace(ctrlKey) == "" {
		t.Fatalf("read the first remote key of the ExternalSecret %s: %v", m12ScopeOwn, err)
	}
	scrub = func(err error) string {
		return m12Scrub(m12Short(err), slices.Concat(probes, []string{strings.TrimSpace(ctrlKey)})...)
	}
	control := fmt.Sprintf("m12-scope-%s-own", run)
	names := make([]string, count)
	create := func(name, remote string) {
		body, err := json.Marshal(map[string]any{
			"apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
			"metadata": map[string]any{"name": name, "namespace": m12ScopeNamespace, "labels": map[string]any{testNamespaceLabel: "true"}},
			"spec": map[string]any{
				"refreshInterval": "1h",
				"secretStoreRef":  map[string]any{"kind": storeRef[0], "name": storeRef[1]},
				"target":          map[string]any{"name": name, "creationPolicy": "Owner"},
				"data":            []any{map[string]any{"secretKey": "v", "remoteRef": map[string]any{"key": remote}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		m12Track(t, cluster, m12ScopeNamespace, "externalsecret", name)
		m12Track(t, cluster, m12ScopeNamespace, "secret", name)
		if _, err := kubectl(t, cluster, string(body), "create", "-f", "-"); err != nil {
			t.Fatalf("create the ExternalSecret %s in %s: %s", name, cluster, scrub(err))
		}
	}
	create(control, strings.TrimSpace(ctrlKey))
	for i, key := range probes {
		names[i] = fmt.Sprintf("m12-scope-%s-%d", run, i)
		create(names[i], key)
	}

	t.Run("foreign_items_refused", func(t *testing.T) {
		seenNotReady := make([]bool, count)
		end := time.Now().Add(m12ScopeWindow)
		for {
			for i, name := range names {
				if got, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "secret", name, "--ignore-not-found", "-o", "name"); err != nil {
					t.Errorf("read the target Secret %d: %s", i+1, scrub(err))
				} else if strings.TrimSpace(got) != "" {
					t.Errorf("the store of %s gave the target Secret of foreign item %d of %d", cluster, i+1, count)
				}
				ready, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "externalsecret", name, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
				if err != nil {
					t.Errorf("read the ExternalSecret %d: %s", i+1, scrub(err))
					continue
				}
				switch strings.TrimSpace(ready) {
				case "True":
					t.Errorf("the ExternalSecret of foreign item %d of %d is Ready", i+1, count)
				case "False":
					seenNotReady[i] = true
				}
			}
			if t.Failed() || time.Now().After(end) {
				break
			}
			time.Sleep(5 * time.Second)
		}
		for i, seen := range seenNotReady {
			if !seen {
				t.Errorf("the ExternalSecret of foreign item %d of %d never reported Ready False, so the store may not have answered it", i+1, count)
			}
		}
	})

	t.Run("own_items_read", func(t *testing.T) {
		waitFor(t, "the store of "+cluster+" to read the own item into a target Secret", m12ScopeWindow, func() (bool, string) {
			ready, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "externalsecret", control, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
			if err != nil {
				return false, scrub(err)
			}
			got, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "secret", control, "--ignore-not-found", "-o", "name")
			return strings.TrimSpace(ready) == "True" && err == nil && strings.TrimSpace(got) != "", "Ready " + strings.TrimSpace(ready)
		})
		ready, err := kubectl(t, cluster, "", "-n", m12ScopeNamespace, "get", "externalsecret", m12ScopeOwn, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
		if err != nil || strings.TrimSpace(ready) != "True" {
			t.Errorf("the ExternalSecret %s of %s has Ready %q (%v), want True", m12ScopeOwn, cluster, strings.TrimSpace(ready), err)
		}
	})
}
