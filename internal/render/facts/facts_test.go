package facts

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

type countingSource struct {
	n      atomic.Int32
	values map[string]string
}

func (c *countingSource) Fetch(_ context.Context, name string) (json.RawMessage, error) {
	c.n.Add(1)
	return json.RawMessage(c.values[name]), nil
}

func TestLookupRefusesUnknownNames(t *testing.T) {
	for _, name := range []string{"exec", "cluster", "cluster/../etc", "live-cells/x", "image/UPPER", "http://x"} {
		if _, err := Lookup(name); err == nil {
			t.Errorf("Lookup(%q) succeeded, want an error", name)
		}
	}
	for _, name := range []string{"cluster/dev-cp", "live-cells", "mgmt-signing-pub", "operator-keys/dev-cp", "image/cluster-jwt-server", "keytest/dev-cell-1"} {
		if _, err := Lookup(name); err != nil {
			t.Errorf("Lookup(%q): %v", name, err)
		}
	}
}

func TestRecorderFetchesOnceAndCanonicalises(t *testing.T) {
	src := &countingSource{values: map[string]string{
		"cluster/dev-cp": `{"b": "2", "a": "1"}`,
		"live-cells":     `null`,
	}}
	r := NewRecorder(src)
	names := []string{"cluster/dev-cp", "cluster/dev-cp", "live-cells", "cluster/dev-cp"}
	got, err := r.GetAll(context.Background(), names)
	if err != nil {
		t.Fatal(err)
	}
	if n := src.n.Load(); n != 2 {
		t.Fatalf("source fetched %d times, want 2", n)
	}
	if s := string(got["cluster/dev-cp"]); s != `{"a":"1","b":"2"}` {
		t.Fatalf("cluster/dev-cp = %s", s)
	}
	if s := string(got["live-cells"]); s != `[]` {
		t.Fatalf("live-cells = %s, want []", s)
	}
}

func TestRecorderRefusesBadShape(t *testing.T) {
	r := NewRecorder(&countingSource{values: map[string]string{"mgmt-signing-pub": `["a"]`}})
	if _, err := r.Get(context.Background(), "mgmt-signing-pub"); err == nil || !strings.Contains(err.Error(), "want a string") {
		t.Fatalf("err = %v", err)
	}
}

func TestGateSecurityFacts(t *testing.T) {
	render := func(key, cells string) Lock {
		r := NewRecorder(&countingSource{values: map[string]string{"mgmt-signing-pub": key, "live-cells": cells}})
		if _, err := r.GetAll(context.Background(), []string{"mgmt-signing-pub", "live-cells"}); err != nil {
			t.Fatal(err)
		}
		return r.Lock()
	}
	prev := render(`"k1"`, `["a"]`)
	if err := Gate(prev, render(`"k1"`, `["a","b"]`), nil); err != nil {
		t.Fatalf("an info change failed the gate: %v", err)
	}
	if err := Gate(prev, render(`"k2"`, `["a"]`), nil); err == nil || !strings.Contains(err.Error(), "mgmt-signing-pub") {
		t.Fatalf("a key change passed the gate: %v", err)
	}
	if err := Gate(prev, render(`"k2"`, `["a"]`), []string{"mgmt-signing-pub"}); err != nil {
		t.Fatalf("an accepted change failed: %v", err)
	}
	if err := Gate(Lock{}, render(`"k2"`, `["a"]`), nil); err != nil {
		t.Fatalf("a first render failed: %v", err)
	}
}

func TestReplayServesOnlyTheLock(t *testing.T) {
	r := NewRecorder(&countingSource{values: map[string]string{"live-cells": `["a"]`}})
	if _, err := r.Get(context.Background(), "live-cells"); err != nil {
		t.Fatal(err)
	}
	lock := r.Lock()
	again := NewRecorder(Replay(lock))
	if _, err := again.Get(context.Background(), "live-cells"); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Get(context.Background(), "mgmt-signing-pub"); err == nil {
		t.Fatal("replay served a fact that the lock lacks")
	}
	a, _ := lock.Marshal()
	b, _ := again.Lock().Marshal()
	if string(a) != string(b) || lock.Digest() != again.Lock().Digest() {
		t.Fatalf("replay lock differs:\n%s\n%s", a, b)
	}
}
