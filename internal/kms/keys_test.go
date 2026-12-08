package kms

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	idA = "20261201T000000Z"
	idB = "20261202T000000Z"
	idC = "20261203T000000Z"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, KEKSize) }

func TestWrapUnwrapRoundTrip(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	if err := ring.AddKEK("dev-cp", idA, key(1)); err != nil {
		t.Fatal(err)
	}
	dek := []byte("a data key of the API server")
	id, wrapped, err := ring.Wrap("dev-cp", dek)
	if err != nil || id != idA {
		t.Fatalf("Wrap: %q %v", id, err)
	}
	if bytes.Contains(wrapped, dek) {
		t.Fatal("the wrapped bytes hold the data key")
	}
	got, err := ring.Unwrap("dev-cp", id, wrapped)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("Unwrap: %q %v", got, err)
	}
	_, other, _ := ring.Wrap("dev-cp", dek)
	if bytes.Equal(wrapped, other) {
		t.Fatal("two wraps of one data key are equal: the nonce repeats")
	}
	tampered := bytes.Clone(wrapped)
	tampered[len(tampered)-1] ^= 1
	if _, err := ring.Unwrap("dev-cp", id, tampered); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("a tampered wrap opened: %v", err)
	}
	if _, _, err := ring.Wrap("other", dek); !errors.Is(err, ErrNoKEK) {
		t.Fatalf("Wrap for a cluster with no KEK: %v", err)
	}
}

func TestWrapIsBoundToClusterAndKeyID(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	// Two clusters with the same KEK bytes: only the authenticated data tells them apart.
	for _, c := range []string{"a", "b"} {
		if err := ring.AddKEK(c, idA, key(7)); err != nil {
			t.Fatal(err)
		}
	}
	_, wrapped, _ := ring.Wrap("a", []byte("dek"))
	if _, err := ring.Unwrap("b", idA, wrapped); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("a wrap of cluster a opened under cluster b: %v", err)
	}
}

func TestKeyIDNeverRepeats(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	if err := ring.AddKEK("a", idB, key(1)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{idB, idA} {
		if err := ring.AddKEK("a", id, key(2)); !errors.Is(err, ErrKeyID) {
			t.Fatalf("AddKEK with key_id %s: %v, want ErrKeyID", id, err)
		}
	}
	if err := ring.AddKEK("a", idC, key(3)); err != nil {
		t.Fatal(err)
	}
	if got := ring.Active("a"); got != idB {
		t.Fatalf("a new key became active before Promote: %s", got)
	}
	if err := ring.Promote("a", idC); err != nil {
		t.Fatal(err)
	}
	if err := ring.Promote("a", idB); !errors.Is(err, ErrKeyID) {
		t.Fatalf("Promote of an older key_id: %v", err)
	}
	if err := ring.Retire("a", idB); err != nil {
		t.Fatal(err)
	}
	if err := ring.AddKEK("a", idB, key(4)); !errors.Is(err, ErrKeyID) {
		t.Fatalf("a retired key_id came back: %v", err)
	}
	if _, err := ReadKeys(strings.NewReader(string(FormatKEKLine("a", idA, key(1))) + "\n" + string(FormatKEKLine("a", idA, key(2))) + "\n")); err == nil {
		t.Fatal("ReadKeys took the same key_id twice")
	}
}

func TestUnwrapRetiredKeyRefused(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	_ = ring.AddKEK("a", idA, key(1))
	_, wrapped, _ := ring.Wrap("a", []byte("dek"))
	_ = ring.AddKEK("a", idB, key(2))
	if err := ring.Retire("a", idA); err == nil {
		t.Fatal("the active key retired")
	}
	if err := ring.Promote("a", idB); err != nil {
		t.Fatal(err)
	}
	if got, err := ring.Unwrap("a", idA, wrapped); err != nil || string(got) != "dek" {
		t.Fatalf("an older key must unwrap until it retires: %q %v", got, err)
	}
	if err := ring.Retire("a", idA); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Unwrap("a", idA, wrapped); !errors.Is(err, ErrRetired) {
		t.Fatalf("Unwrap under a retired key: %v", err)
	}
	if _, err := ring.Unwrap("a", idC, wrapped); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Unwrap under an unknown key: %v", err)
	}
}

func TestRetireZeroesTheKey(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	_ = ring.AddKEK("a", idA, key(1))
	_ = ring.AddKEK("a", idB, key(2))
	_ = ring.Promote("a", idB)
	held := ring.s.clusters["a"].keys[idA]
	if err := ring.Retire("a", idA); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(held, make([]byte, KEKSize)) {
		t.Fatal("Retire left the key bytes in memory")
	}
	live := ring.s.clusters["a"].keys[idB]
	ring.Zero()
	if !bytes.Equal(live, make([]byte, KEKSize)) {
		t.Fatal("Zero left the key bytes in memory")
	}
}

func TestAddKEKCopiesTheKey(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	k := key(5)
	_ = ring.AddKEK("a", idA, k)
	clear(k)
	_, wrapped, _ := ring.Wrap("a", []byte("dek"))
	if got, err := ring.Unwrap("a", idA, wrapped); err != nil || string(got) != "dek" {
		t.Fatalf("the ring shares the caller buffer: %v", err)
	}
}

func TestReadKeysAndNewestIsActive(t *testing.T) {
	t.Parallel()
	tlsKey, _ := GenerateTLS()
	tlsLine, err := FormatTLSLine(idA, tlsKey)
	if err != nil {
		t.Fatal(err)
	}
	in := string(FormatKEKLine("a", idB, key(2))) + "\n\n" + string(FormatKEKLine("a", idA, key(1))) + "\n" +
		string(tlsLine) + "\n" + string(FormatKEKLine("b", idA, key(3))) + "\n" + EndMarker + "\n" + "ignored after the marker"
	ring, err := ReadKeysComplete(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if ring.Active("a") != idB || ring.Active("b") != idA || ring.Active("c") != "" {
		t.Fatalf("active: %s %s", ring.Active("a"), ring.Active("b"))
	}
	if id, _, ok := ring.TLS(); !ok || id != idA {
		t.Fatal("no TLS key")
	}
	if _, err := ReadKeysComplete(strings.NewReader(string(FormatKEKLine("a", idA, key(1))) + "\n")); !errors.Is(err, ErrTruncated) {
		t.Fatalf("a stream with no end marker: %v", err)
	}
	empty, err := ReadKeysComplete(strings.NewReader(EndMarker + "\n"))
	if err != nil || len(empty.Clusters()) != 0 {
		t.Fatalf("an empty stream: %v", err)
	}
}

// An error from ReadKeys names a line number and never a byte of the line.
func TestReadKeysErrorsHoldNoKeyByte(t *testing.T) {
	t.Parallel()
	marker := "MARKEDKEYBYTES0123456789abcdefghijklmnop"
	bad := []string{
		KEKPrefix + ":a:" + idA + ":" + marker,
		KEKPrefix + ":A_:" + idA + ":" + marker,
		KEKPrefix + ":a:bad:" + marker,
		TLSPrefix + ":" + idA + ":" + marker,
		marker,
		KEKPrefix + ":a:" + idA + ":" + marker + ":extra",
	}
	for _, line := range bad {
		_, err := ReadKeys(strings.NewReader("\n" + line + "\n"))
		if err == nil {
			t.Fatalf("line %q was accepted", line)
		}
		if strings.Contains(err.Error(), "MARKED") || strings.Contains(err.Error(), "abcdef") {
			t.Fatalf("the error holds key text: %v", err)
		}
	}
	long := strings.Repeat("x", maxLine+10)
	if _, err := ReadKeys(strings.NewReader(long)); err == nil || strings.Contains(err.Error(), "xxxx") {
		t.Fatalf("a long line: %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom MARKED") }

func TestReadKeysReadErrorHoldsNoStreamText(t *testing.T) {
	t.Parallel()
	_, err := ReadKeys(io.MultiReader(strings.NewReader("KMS-KEK:a:"), failingReader{}))
	if err == nil || strings.Contains(err.Error(), "MARKED") {
		t.Fatalf("error: %v", err)
	}
}

func TestRemoteNamesThreeParts(t *testing.T) {
	t.Parallel()
	got, err := RemoteName("poc-kms", KEKSection("dev-cp"), idA)
	if err != nil || got != "poc-kms/dev-cp-kek/20261201T000000Z" {
		t.Fatalf("RemoteName: %q %v", got, err)
	}
	if got, err := RemoteName("poc-kms", TLSSection, idA); err != nil || got != "poc-kms/kmsd-tls/20261201T000000Z" {
		t.Fatalf("TLS name: %q %v", got, err)
	}
	for _, c := range [][3]string{
		{"", "s", idA}, {"a/b", "s", idA}, {"a", "", idA}, {"a", "s/t", idA}, {"a", "s", ""}, {"a", "s", "yesterday"},
		{"a b", "s", idA}, {"a", "s\n", idA}, {"a", "s", idA + "/x"}, {"a:b", "s", idA},
	} {
		if got, err := RemoteName(c[0], c[1], c[2]); err == nil {
			t.Errorf("RemoteName(%q, %q, %q) = %q, want an error", c[0], c[1], c[2], got)
		}
	}
}

func TestKeysCacheHoldsPublicDataOnly(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "keys.env")
	entries := []CacheEntry{
		{Kind: KindKEK, Cluster: "b", KeyID: idA, State: StateRetired, Name: "item/b-kek/" + idA},
		{Kind: KindKEK, Cluster: "a", KeyID: idB, State: StateActive, Name: "item/a-kek/" + idB},
		{Kind: KindTLS, Cluster: "-", KeyID: idA, State: StateActive, Name: "item/kmsd-tls/" + idA},
	}
	if err := SaveCache(path, entries); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCache(path)
	if err != nil || len(got) != 3 || got[0].Cluster != "a" || got[2].Kind != KindTLS {
		t.Fatalf("LoadCache: %+v %v", got, err)
	}
	if got, err := LoadCache(filepath.Join(t.TempDir(), "absent")); err != nil || got != nil {
		t.Fatalf("a missing cache: %v %v", got, err)
	}
	kek := string(FormatKEKLine("a", idA, key(9)))
	tlsKey, _ := GenerateTLS()
	tlsLine, _ := FormatTLSLine(idA, tlsKey)
	for _, bad := range []CacheEntry{
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: StateActive, Name: kek},
		{Kind: KindKEK, Cluster: kek, KeyID: idA, State: StateActive, Name: "item/a-kek/" + idA},
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: string(tlsLine), Name: "item/a-kek/" + idA},
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: StateActive, Name: "item/a-kek/" + idA + "/" + strings.Repeat("A", 44)},
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: StateActive, Name: "item/a-kek/" + idB},
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: StateActive, Name: "item/other/" + idA},
		{Kind: KindKEK, Cluster: "a", KeyID: idA, State: "KMS active", Name: "item/a-kek/" + idA},
		{Kind: "kek2", Cluster: "a", KeyID: idA, State: StateActive, Name: "item/a-kek/" + idA},
	} {
		if err := SaveCache(filepath.Join(t.TempDir(), "k"), []CacheEntry{bad}); err == nil {
			t.Errorf("SaveCache took %+v", bad)
		}
	}
	for _, line := range []string{
		"kek a " + idA + " active item/a-kek/" + idA + " " + strings.Repeat("A", 44),
		"kek a " + idA + " active " + kek,
		"KMS-KEK:a:" + idA + ":" + strings.Repeat("A", 44),
		"kek a " + idA + " active item/a-kek/" + idA + "\tx",
	} {
		p := filepath.Join(t.TempDir(), "keys.env")
		if err := os.WriteFile(p, []byte(line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCache(p); err == nil {
			t.Errorf("LoadCache took %q", line)
		}
	}
}

func TestRingIsSafeForConcurrentUse(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	_ = ring.AddKEK("a", idA, key(1))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_, w, err := ring.Wrap("a", []byte("dek"))
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := ring.Unwrap("a", idA, w); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Equal key bytes under two key_ids still do not open each other's wrapped keys: the key_id is authenticated data.
func TestWrapIsBoundToKeyID(t *testing.T) {
	t.Parallel()
	ring := NewKeyRing()
	_ = ring.AddKEK("a", idA, key(7))
	_ = ring.AddKEK("a", idB, key(7))
	_, wrapped, _ := ring.Wrap("a", []byte("dek"))
	if err := ring.Promote("a", idB); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Unwrap("a", idB, wrapped); !errors.Is(err, ErrUnwrap) {
		t.Fatalf("a wrap under %s opened under %s: %v", idA, idB, err)
	}
	if got, err := ring.Unwrap("a", idA, wrapped); err != nil || string(got) != "dek" {
		t.Fatalf("under its own key_id: %q %v", got, err)
	}
}
