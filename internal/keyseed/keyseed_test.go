package keyseed

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
)

const prefix = "TEST-ED25519-SEED:"

func key(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func TestKeyseedRoundTrip(t *testing.T) {
	k := key(7)
	line := Format(prefix, k)
	if line != prefix+base64.StdEncoding.EncodeToString(k.Seed()) {
		t.Fatal("Format gives another line")
	}
	for _, in := range []string{line, line + "\n", line + "\r\n"} {
		got, err := Parse(prefix, strings.NewReader(in))
		if err != nil || !got.Equal(k) {
			t.Fatalf("Parse: %v", err)
		}
	}
	if Format(prefix, k[:5]) != "" {
		t.Error("Format accepts a short key")
	}
	if _, err := Parse("OTHER:", strings.NewReader(line)); err == nil {
		t.Error("Parse accepts another prefix")
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("pipe closed secret") }

func TestKeyseedErrorsCarryNoInput(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(key(9).Seed())
	line := prefix + b64
	for _, in := range []string{"", "\n", b64, line + "\n" + line, line + strings.Repeat("A", 400),
		prefix + b64[:20] + "!" + b64[21:], prefix + base64.StdEncoding.EncodeToString(key(9).Seed()[:31])} {
		_, err := Parse(prefix, strings.NewReader(in))
		if err == nil {
			t.Fatalf("Parse accepts %d bytes", len(in))
		}
		if m := err.Error(); strings.Contains(m, b64[:8]) || strings.Contains(m, "TEST") {
			t.Errorf("error %q holds input", m)
		}
	}
	_, err := Parse(prefix, failReader{})
	if !errors.Is(err, ErrRead) || strings.Contains(err.Error(), "secret") {
		t.Errorf("read error: %v", err)
	}
	r := &countReader{r: strings.NewReader(line + "\n" + strings.Repeat("#", 1000))}
	if _, err := Parse(prefix, r); err == nil || r.n > MaxRead {
		t.Errorf("read %d bytes, err %v", r.n, err)
	}
}

type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}
