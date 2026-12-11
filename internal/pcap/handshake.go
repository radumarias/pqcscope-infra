// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package pcap

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// TLS named groups (IANA TLS Supported Groups registry).
var groupNames = map[uint16]string{
	0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001d: "x25519", 0x001e: "x448",
	0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
	0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
	0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
	0x6399: "X25519Kyber768Draft00",
}

// GroupName returns the registry name of a TLS group code.
func GroupName(g uint16) string {
	if n, ok := groupNames[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", g)
}

// PQGroup reports whether a TLS group name is an ML-KEM hybrid or pure ML-KEM.
func PQGroup(name string) bool { return strings.Contains(strings.ToUpper(name), "MLKEM") }

// PQKex reports whether an SSH key-exchange name is a post-quantum hybrid.
func PQKex(name string) bool {
	return strings.HasPrefix(name, "mlkem") || strings.HasPrefix(name, "sntrup")
}

var hrrRandom = []byte{0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c}

func isClientHello(b []byte) bool {
	return len(b) >= 6 && b[0] == 22 && b[1] == 3 && b[5] == 1
}

// analyze inspects the client and server streams of one connection.
func analyze(cs, ss []byte) (Handshake, bool) {
	switch {
	case bytes.HasPrefix(cs, []byte("SSH-")) || bytes.HasPrefix(ss, []byte("SSH-")) || bytes.Contains(firstLine(ss), []byte("SSH-")):
		return sshHandshake(cs, ss)
	case isClientHello(cs):
		return tlsHandshake(cs, ss)
	}
	return Handshake{}, false
}

func firstLine(b []byte) []byte {
	if i := bytes.IndexByte(b, '\n'); i >= 0 && i < 512 {
		return b[:i]
	}
	return nil
}

// ---- TLS ---------------------------------------------------------------

// handshakeMessages returns the plaintext handshake messages at the start
// of a TLS stream, stopping at the first non-handshake record.
func handshakeMessages(b []byte) [][]byte {
	var hs []byte
	for len(b) >= 5 && b[0] == 22 {
		n := int(binary.BigEndian.Uint16(b[3:]))
		if 5+n > len(b) {
			hs = append(hs, b[5:]...)
			break
		}
		hs = append(hs, b[5:5+n]...)
		b = b[5+n:]
	}
	var msgs [][]byte
	for len(hs) >= 4 {
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if 4+n > len(hs) {
			break
		}
		msgs = append(msgs, hs[:4+n])
		hs = hs[4+n:]
	}
	return msgs
}

type reader struct {
	b  []byte
	ok bool
}

func (r *reader) u8() int {
	if len(r.b) < 1 {
		r.ok = false
		return 0
	}
	v := int(r.b[0])
	r.b = r.b[1:]
	return v
}
func (r *reader) u16() int {
	if len(r.b) < 2 {
		r.ok = false
		return 0
	}
	v := int(binary.BigEndian.Uint16(r.b))
	r.b = r.b[2:]
	return v
}
func (r *reader) bytes(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.ok = false
		r.b = nil
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// extensions parses a TLS extension block into type -> data.
func extensions(r *reader) map[int][]byte {
	out := map[int][]byte{}
	ext := &reader{b: r.bytes(r.u16()), ok: r.ok}
	for ext.ok && len(ext.b) >= 4 {
		t := ext.u16()
		out[t] = ext.bytes(ext.u16())
	}
	return out
}

func tlsHandshake(cs, ss []byte) (Handshake, bool) {
	h := Handshake{Protocol: "tls"}
	msgs := handshakeMessages(cs)
	if len(msgs) == 0 || msgs[0][0] != 1 {
		return h, false
	}
	r := &reader{b: msgs[0][4:], ok: true}
	r.u16()
	r.bytes(32)
	r.bytes(r.u8())
	r.bytes(r.u16())
	r.bytes(r.u8())
	exts := extensions(r)
	if d, ok := exts[0]; ok { // server_name
		sr := &reader{b: d, ok: true}
		sr.u16()
		if sr.u8() == 0 {
			h.SNI = string(sr.bytes(sr.u16()))
		}
	}
	if d, ok := exts[10]; ok { // supported_groups
		gr := &reader{b: d, ok: true}
		l := &reader{b: gr.bytes(gr.u16()), ok: true}
		for l.ok && len(l.b) >= 2 {
			h.ClientGroups = append(h.ClientGroups, GroupName(uint16(l.u16())))
		}
	}
	if d, ok := exts[51]; ok { // key_share
		kr := &reader{b: d, ok: true}
		l := &reader{b: kr.bytes(kr.u16()), ok: true}
		for l.ok && len(l.b) >= 4 {
			h.ClientShares = append(h.ClientShares, GroupName(uint16(l.u16())))
			l.bytes(l.u16())
		}
	}
	for _, g := range h.ClientGroups {
		h.ClientOffered = h.ClientOffered || PQGroup(g)
	}
	// Server side: ServerHello, possibly an HRR first, then (TLS 1.2) the
	// ServerKeyExchange.
	for _, m := range handshakeMessages(ss) {
		switch m[0] {
		case 2:
			sr := &reader{b: m[4:], ok: true}
			legacy := sr.u16()
			random := sr.bytes(32)
			sr.bytes(sr.u8())
			sr.u16()
			sr.u8()
			sext := extensions(sr)
			version := legacy
			if d, ok := sext[43]; ok && len(d) >= 2 {
				version = int(binary.BigEndian.Uint16(d))
			}
			h.Version = versionName(version)
			if d, ok := sext[51]; ok && len(d) >= 2 {
				h.Group = GroupName(binary.BigEndian.Uint16(d))
			}
			if !bytes.Equal(random, hrrRandom) && version == 0x0304 {
				h.Hybrid = PQGroup(h.Group)
				return h, true
			}
		case 12: // ServerKeyExchange (TLS 1.2 ECDHE)
			if len(m) >= 7 && m[4] == 3 {
				h.Group = GroupName(binary.BigEndian.Uint16(m[5:]))
			}
		}
	}
	h.Hybrid = PQGroup(h.Group) && h.Version == "TLS 1.3"
	return h, true
}

func versionName(v int) string {
	switch v {
	case 0x0300:
		return "SSL 3.0"
	case 0x0301:
		return "TLS 1.0"
	case 0x0302:
		return "TLS 1.1"
	case 0x0303:
		return "TLS 1.2"
	case 0x0304:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// ---- SSH ---------------------------------------------------------------

// kexinit returns the kex_algorithms name-list from the first SSH_MSG_KEXINIT
// after the identification line.
func kexinit(b []byte) []string {
	for i := 0; i < 16 && len(b) > 0; i++ { // skip the banner and any lines before it
		j := bytes.IndexByte(b, '\n')
		if j < 0 {
			return nil
		}
		line := b[:j]
		b = b[j+1:]
		if bytes.HasPrefix(line, []byte("SSH-")) {
			break
		}
	}
	if len(b) < 6 {
		return nil
	}
	plen := int(binary.BigEndian.Uint32(b))
	if plen < 2 || plen > 35000 || 4+plen > len(b) {
		return nil
	}
	pad := int(b[4])
	payload := b[5 : 4+plen-pad]
	if len(payload) < 21 || payload[0] != 20 {
		return nil
	}
	p := payload[17:]
	if len(p) < 4 {
		return nil
	}
	n := int(binary.BigEndian.Uint32(p))
	if 4+n > len(p) {
		return nil
	}
	return strings.Split(string(p[4:4+n]), ",")
}

func sshHandshake(cs, ss []byte) (Handshake, bool) {
	h := Handshake{Protocol: "ssh", ClientKex: kexinit(cs), ServerKex: kexinit(ss)}
	if h.ClientKex == nil && h.ServerKex == nil {
		return h, false
	}
	for _, c := range h.ClientKex {
		for _, s := range h.ServerKex {
			if c == s {
				h.Kex = c
				h.Hybrid = PQKex(c)
				return h, true
			}
		}
	}
	return h, true
}
