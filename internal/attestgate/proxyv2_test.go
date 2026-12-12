package attestgate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"
)

// readProxyV2 decodes a PROXY protocol version 2 header, as section 2.2 of the specification lays it out.
func readProxyV2(r io.Reader) (src, dst netip.AddrPort, err error) {
	var fixed [16]byte
	if _, err = io.ReadFull(r, fixed[:]); err != nil {
		return
	}
	if !bytes.Equal(fixed[:12], []byte("\r\n\r\n\x00\r\nQUIT\n")) {
		err = errors.New("bad signature")
		return
	}
	if fixed[12] != 0x21 {
		err = errors.New("not version 2 command PROXY")
		return
	}
	body := make([]byte, binary.BigEndian.Uint16(fixed[14:16]))
	if _, err = io.ReadFull(r, body); err != nil {
		return
	}
	var n int
	switch fixed[13] {
	case 0x11:
		n = 4
	case 0x21:
		n = 16
	default:
		err = errors.New("unsupported family")
		return
	}
	if len(body) != 2*n+4 {
		err = errors.New("bad length")
		return
	}
	s, _ := netip.AddrFromSlice(body[:n])
	d, _ := netip.AddrFromSlice(body[n : 2*n])
	src = netip.AddrPortFrom(s, binary.BigEndian.Uint16(body[2*n:]))
	dst = netip.AddrPortFrom(d, binary.BigEndian.Uint16(body[2*n+2:]))
	return
}

func TestWriteProxyV2(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		src, dst string
		fam      byte
		length   int
		wantSrc  string
	}{
		"ipv4":        {"172.18.0.4:51000", "10.244.0.9:8082", 0x11, 12, "172.18.0.4:51000"},
		"ipv6":        {"[fd00::4]:51000", "[fd00::9]:8082", 0x21, 36, "[fd00::4]:51000"},
		"mapped":      {"[::ffff:172.18.0.4]:51000", "10.244.0.9:8082", 0x11, 12, "172.18.0.4:51000"},
		"mixed v6 v4": {"[fd00::4]:51000", "10.244.0.9:8082", 0x21, 36, "[fd00::4]:51000"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			if err := WriteProxyV2(&buf, netip.MustParseAddrPort(tc.src), netip.MustParseAddrPort(tc.dst)); err != nil {
				t.Fatal(err)
			}
			raw := buf.Bytes()
			if raw[12] != 0x21 || raw[13] != tc.fam || len(raw) != 16+tc.length {
				t.Fatalf("header % x", raw[:16])
			}
			src, _, err := readProxyV2(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			if want := netip.MustParseAddrPort(tc.wantSrc).Addr(); src.Addr().Unmap() != want {
				t.Fatalf("source %v, want %v", src.Addr(), want)
			}
			if src.Port() != 51000 {
				t.Fatalf("port %d", src.Port())
			}
		})
	}
}

func TestWriteProxyV2InvalidAddress(t *testing.T) {
	t.Parallel()
	if err := WriteProxyV2(io.Discard, netip.AddrPort{}, netip.MustParseAddrPort("10.0.0.1:1")); err == nil {
		t.Fatal("an invalid source gave no error")
	}
}
