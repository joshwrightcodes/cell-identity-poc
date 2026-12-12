package attestgate

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

var proxyV2Signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

const (
	proxyV2Proxy = 0x21
	proxyV2TCP4  = 0x11
	proxyV2TCP6  = 0x21
)

// WriteProxyV2 writes a PROXY protocol version 2 header with command PROXY for a TCP connection from
// src to dst. It writes IPv4 addresses when both are IPv4 and IPv6 addresses otherwise, and no TLV.
func WriteProxyV2(w io.Writer, src, dst netip.AddrPort) error {
	s, d := src.Addr().Unmap().WithZone(""), dst.Addr().Unmap().WithZone("")
	if !s.IsValid() || !d.IsValid() {
		return errors.New("attestgate: proxy header needs valid addresses")
	}
	four := s.Is4() && d.Is4()
	fam, body := byte(proxyV2TCP6), 36
	if four {
		fam, body = proxyV2TCP4, 12
	}
	buf := make([]byte, 0, 16+body)
	buf = append(buf, proxyV2Signature...)
	buf = append(buf, proxyV2Proxy, fam)
	buf = binary.BigEndian.AppendUint16(buf, uint16(body))
	if four {
		sb, db := s.As4(), d.As4()
		buf = append(buf, sb[:]...)
		buf = append(buf, db[:]...)
	} else {
		sb, db := s.As16(), d.As16()
		buf = append(buf, sb[:]...)
		buf = append(buf, db[:]...)
	}
	buf = binary.BigEndian.AppendUint16(buf, src.Port())
	buf = binary.BigEndian.AppendUint16(buf, dst.Port())
	_, err := w.Write(buf)
	return err
}
