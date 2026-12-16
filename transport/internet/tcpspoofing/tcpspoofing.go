// Package tcpspoofing implements the "wrong sequence" SNI spoofing trick: right after the
// TCP handshake a fake TLS ClientHello carrying an allowed SNI is injected with a sequence
// number outside the server's window. A DPI box tracking the flow reads the fake SNI, while
// the real server drops the segment. Needs a raw socket: root (CAP_NET_RAW), Linux/Android, IPv4.
package tcpspoofing

import (
	"crypto/rand"
	"strings"
	"syscall"
)

// Controller has the same shape as internet.Controllers entries (used to protect the raw
// socket from the VPN on Android).
type Controller = func(network, address string, c syscall.RawConn) error

// Option is a parsed "TCP-Spoofing.<domain>" dialMode option.
type Option struct {
	SNI string
}

// Parse reads the part of the dialMode after "TCP-Spoofing.": the fake SNI domain.
func Parse(spec string) (*Option, bool) {
	spec = strings.ToLower(strings.TrimSpace(spec))
	if spec == "" || len(spec) > 200 || strings.ContainsAny(spec, " /:;,|") || !strings.Contains(spec, ".") {
		return nil, false
	}
	return &Option{SNI: spec}, true
}

func u16(b []byte, v int) []byte { return append(b, byte(v>>8), byte(v)) }

// buildClientHello makes a TLS 1.3 style ClientHello record of 517 bytes (as long as the
// SNI allows) with random, session id and key share filled with random bytes.
func buildClientHello(sni string) []byte {
	rnd, sid, ks := make([]byte, 32), make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(rnd)
	_, _ = rand.Read(sid)
	_, _ = rand.Read(ks)

	var ext []byte
	// server_name
	ext = u16(ext, 0)
	ext = u16(ext, len(sni)+5)
	ext = u16(ext, len(sni)+3)
	ext = append(ext, 0)
	ext = u16(ext, len(sni))
	ext = append(ext, sni...)
	// supported_groups: x25519, secp256r1, secp384r1
	ext = append(ext, 0, 10, 0, 8, 0, 6, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18)
	// ec_point_formats
	ext = append(ext, 0, 11, 0, 2, 1, 0)
	// signature_algorithms
	ext = append(ext, 0, 13, 0, 14, 0, 12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01)
	// ALPN: h2, http/1.1
	ext = append(ext, 0, 16, 0, 14, 0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1')
	// supported_versions: 1.3, 1.2
	ext = append(ext, 0, 43, 0, 5, 4, 3, 4, 3, 3)
	// key_share: x25519
	ext = append(ext, 0, 51, 0, 38, 0, 36, 0x00, 0x1d, 0x00, 0x20)
	ext = append(ext, ks...)
	// padding up to 517 bytes in total (fixed part is 100 bytes plus the extensions)
	if pad := 517 - 100 - len(ext) - 4; pad >= 0 {
		ext = u16(ext, 21)
		ext = u16(ext, pad)
		ext = append(ext, make([]byte, pad)...)
	}

	body := []byte{3, 3}
	body = append(body, rnd...)
	body = append(body, 32)
	body = append(body, sid...)
	suites := []byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8}
	body = u16(body, len(suites))
	body = append(body, suites...)
	body = append(body, 1, 0)
	body = u16(body, len(ext))
	body = append(body, ext...)

	hs := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 3, 1}
	rec = u16(rec, len(hs))
	return append(rec, hs...)
}

// buildPacket makes an IPv4+TCP (PSH|ACK) packet with correct checksums.
func buildPacket(src, dst []byte, sport, dport uint16, seq, ack uint32, payload []byte, ipid uint16) []byte {
	total := 40 + len(payload)
	p := make([]byte, total)
	p[0] = 0x45
	p[2], p[3] = byte(total>>8), byte(total)
	p[4], p[5] = byte(ipid>>8), byte(ipid)
	p[6] = 0x40 // DF
	p[8], p[9] = 64, 6
	copy(p[12:16], src)
	copy(p[16:20], dst)
	c := checksum(p[:20], 0)
	p[10], p[11] = byte(c>>8), byte(c)

	t := p[20:]
	t[0], t[1] = byte(sport>>8), byte(sport)
	t[2], t[3] = byte(dport>>8), byte(dport)
	t[4], t[5], t[6], t[7] = byte(seq>>24), byte(seq>>16), byte(seq>>8), byte(seq)
	t[8], t[9], t[10], t[11] = byte(ack>>24), byte(ack>>16), byte(ack>>8), byte(ack)
	t[12] = 5 << 4
	t[13] = 0x18 // PSH|ACK
	t[14], t[15] = 0xff, 0xff
	copy(t[20:], payload)
	var pseudo uint32
	for i := 0; i < 4; i += 2 {
		pseudo += uint32(src[i])<<8 | uint32(src[i+1])
		pseudo += uint32(dst[i])<<8 | uint32(dst[i+1])
	}
	pseudo += 6 + uint32(len(t))
	c = checksum(t, pseudo)
	t[16], t[17] = byte(c>>8), byte(c)
	return p
}

func checksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
