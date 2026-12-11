// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package pcap reads packet captures (pcap and pcapng) offline and reports
// the key exchange that TLS and SSH handshakes in them negotiated (roadmap
// item I4). It connects to nothing: the capture is the only input.
//
// Supported: pcap (both byte orders, micro- and nanosecond), pcapng (SHB,
// IDB, EPB, SPB), link types Ethernet (with 802.1Q tags), raw IP, Linux SLL
// and SLL2, and BSD loopback; IPv4 and IPv6 without extension headers; TCP
// only. Each direction of a TCP connection is reassembled in sequence order
// up to the first gap. Encrypted traffic beyond the handshakes is ignored.
package pcap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Limits keep a hostile capture from exhausting memory.
const (
	MaxPackets   = 2_000_000
	MaxFlows     = 8192
	MaxFlowBytes = 256 << 10 // per direction
)

// Handshake is what one TCP connection showed.
type Handshake struct {
	Protocol string // "tls" or "ssh"
	Client   string // addr:port
	Server   string
	SNI      string
	// TLS
	Version       string   // negotiated, e.g. "TLS 1.3"; "" when the server's reply is missing
	ClientGroups  []string // supported_groups, in client order
	ClientShares  []string // key_share groups the client sent
	Group         string   // negotiated group (ServerHello key_share, HRR or TLS 1.2 ServerKeyExchange)
	Hybrid        bool     // Group is an ML-KEM hybrid (or pure ML-KEM)
	ClientOffered bool     // the client offered a post-quantum group
	// SSH
	ClientKex []string
	ServerKex []string
	Kex       string // negotiated kex: first client algorithm the server also lists
}

type segment struct {
	seq     uint32
	payload []byte
}

type dirKey struct{ src, dst string }

type flow struct {
	syn      bool // a SYN without ACK was seen in this direction (client)
	isn      uint32
	haveISN  bool
	segments []segment
	bytes    int
}

// Read parses a capture and returns the handshakes it found.
func Read(data []byte) ([]Handshake, error) {
	flows := map[dirKey]*flow{}
	var order []dirKey
	add := func(src, dst string, seq uint32, syn, ack bool, payload []byte) {
		k := dirKey{src, dst}
		f := flows[k]
		if f == nil {
			if len(flows) >= MaxFlows {
				return
			}
			f = &flow{}
			flows[k] = f
			order = append(order, k)
		}
		if syn {
			f.isn, f.haveISN = seq+1, true
			if !ack {
				f.syn = true
			}
		}
		if len(payload) > 0 && f.bytes < MaxFlowBytes {
			p := append([]byte(nil), payload...)
			f.segments = append(f.segments, segment{seq, p})
			f.bytes += len(p)
		}
	}
	if err := packets(data, func(link uint32, pkt []byte) {
		src, dst, seq, syn, ack, payload, ok := tcp(link, pkt)
		if ok {
			add(src, dst, seq, syn, ack, payload)
		}
	}); err != nil {
		return nil, err
	}
	var out []Handshake
	seen := map[dirKey]bool{}
	for _, k := range order {
		rev := dirKey{k.dst, k.src}
		if seen[k] || seen[rev] {
			continue
		}
		seen[k], seen[rev] = true, true
		a, b := flows[k], flows[rev]
		as, bs := stream(a), stream(b)
		// Decide who is the client: the SYN sender, else the side whose
		// stream starts like a client (ClientHello), else the higher port.
		client, server, cs, ss := k, rev, as, bs
		switch {
		case b != nil && b.syn && (a == nil || !a.syn):
			client, server, cs, ss = rev, k, bs, as
		case a != nil && a.syn:
		case isClientHello(bs) && !isClientHello(as):
			client, server, cs, ss = rev, k, bs, as
		case !isClientHello(as) && port(k.src) < port(k.dst):
			client, server, cs, ss = rev, k, bs, as
		}
		if h, ok := analyze(cs, ss); ok {
			h.Client, h.Server = client.src, server.src
			out = append(out, h)
		}
	}
	return out, nil
}

func port(addr string) int {
	i := strings.LastIndexByte(addr, ':')
	n := 0
	for _, c := range addr[i+1:] {
		n = n*10 + int(c-'0')
	}
	return n
}

// stream reassembles one direction from its initial sequence number up to
// the first gap.
func stream(f *flow) []byte {
	if f == nil || len(f.segments) == 0 {
		return nil
	}
	segs := append([]segment(nil), f.segments...)
	base := f.isn
	if !f.haveISN {
		base = segs[0].seq
		for _, s := range segs {
			if int32(s.seq-base) < 0 {
				base = s.seq
			}
		}
	}
	sort.SliceStable(segs, func(i, j int) bool { return int32(segs[i].seq-base) < int32(segs[j].seq-base) })
	var out []byte
	for _, s := range segs {
		off := int(int32(s.seq - base))
		if off < 0 {
			continue
		}
		switch {
		case off > len(out):
			return out // gap
		case off+len(s.payload) <= len(out):
			continue // retransmission
		default:
			out = append(out, s.payload[len(out)-off:]...)
		}
		if len(out) >= MaxFlowBytes {
			break
		}
	}
	return out
}

// ---- capture formats --------------------------------------------------------

var errFormat = errors.New("pcap: not a pcap or pcapng capture")

// IsCapture reports whether data starts with a pcap or pcapng magic number.
func IsCapture(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	switch binary.BigEndian.Uint32(data) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a:
		return true
	}
	return false
}

func packets(data []byte, fn func(link uint32, pkt []byte)) error {
	if len(data) < 24 {
		return errFormat
	}
	if binary.BigEndian.Uint32(data) == 0x0a0d0d0a {
		return pcapng(data, fn)
	}
	var bo binary.ByteOrder
	switch binary.BigEndian.Uint32(data) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.BigEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.LittleEndian
	default:
		return errFormat
	}
	link := bo.Uint32(data[20:24]) & 0x0fffffff
	off, n := 24, 0
	for off+16 <= len(data) && n < MaxPackets {
		incl := int(bo.Uint32(data[off+8:]))
		off += 16
		if incl < 0 || off+incl > len(data) {
			break
		}
		fn(link, data[off:off+incl])
		off += incl
		n++
	}
	return nil
}

func pcapng(data []byte, fn func(link uint32, pkt []byte)) error {
	var bo binary.ByteOrder = binary.LittleEndian
	var links []uint32
	off, n := 0, 0
	for off+12 <= len(data) && n < MaxPackets {
		typ := binary.BigEndian.Uint32(data[off:])
		if typ == 0x0a0d0d0a { // section header: byte-order magic decides
			if off+12 > len(data) {
				break
			}
			if binary.BigEndian.Uint32(data[off+8:]) == 0x1a2b3c4d {
				bo = binary.BigEndian
			} else {
				bo = binary.LittleEndian
			}
			links = links[:0]
		} else {
			typ = bo.Uint32(data[off:])
		}
		blen := int(bo.Uint32(data[off+4:]))
		if blen < 12 || off+blen > len(data) {
			break
		}
		body := data[off+8 : off+blen-4]
		switch typ {
		case 1: // interface description
			if len(body) >= 2 {
				links = append(links, uint32(bo.Uint16(body)))
			}
		case 6: // enhanced packet
			if len(body) >= 20 {
				iface := int(bo.Uint32(body))
				capLen := int(bo.Uint32(body[12:]))
				if iface < len(links) && 20+capLen <= len(body) {
					fn(links[iface], body[20:20+capLen])
					n++
				}
			}
		case 3: // simple packet: interface 0, snaplen-bounded
			if len(body) >= 4 && len(links) > 0 {
				fn(links[0], body[4:])
				n++
			}
		}
		off += blen
	}
	return nil
}

// tcp decodes link, IP and TCP headers.
func tcp(link uint32, p []byte) (src, dst string, seq uint32, syn, ack bool, payload []byte, ok bool) {
	var ip []byte
	switch link {
	case 1: // Ethernet
		if len(p) < 14 {
			return
		}
		et := binary.BigEndian.Uint16(p[12:])
		p = p[14:]
		for et == 0x8100 || et == 0x88a8 {
			if len(p) < 4 {
				return
			}
			et = binary.BigEndian.Uint16(p[2:])
			p = p[4:]
		}
		if et != 0x0800 && et != 0x86dd {
			return
		}
		ip = p
	case 101, 12, 14: // raw IP
		ip = p
	case 113: // Linux SLL
		if len(p) < 16 {
			return
		}
		ip = p[16:]
	case 276: // Linux SLL2
		if len(p) < 20 {
			return
		}
		ip = p[20:]
	case 0: // BSD loopback
		if len(p) < 4 {
			return
		}
		ip = p[4:]
	default:
		return
	}
	if len(ip) < 1 {
		return
	}
	var t []byte
	switch ip[0] >> 4 {
	case 4:
		if len(ip) < 20 || ip[9] != 6 {
			return
		}
		ihl := int(ip[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(ip[2:]))
		if ihl < 20 || total < ihl || len(ip) < ihl {
			return
		}
		if total > len(ip) {
			total = len(ip)
		}
		src = fmt.Sprintf("%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15])
		dst = fmt.Sprintf("%d.%d.%d.%d", ip[16], ip[17], ip[18], ip[19])
		t = ip[ihl:total]
	case 6:
		if len(ip) < 40 || ip[6] != 6 {
			return
		}
		plen := int(binary.BigEndian.Uint16(ip[4:]))
		end := 40 + plen
		if end > len(ip) {
			end = len(ip)
		}
		src = "[" + ipv6(ip[8:24]) + "]"
		dst = "[" + ipv6(ip[24:40]) + "]"
		t = ip[40:end]
	default:
		return
	}
	if len(t) < 20 {
		return
	}
	doff := int(t[12]>>4) * 4
	if doff < 20 || doff > len(t) {
		return
	}
	src = fmt.Sprintf("%s:%d", src, binary.BigEndian.Uint16(t[0:]))
	dst = fmt.Sprintf("%s:%d", dst, binary.BigEndian.Uint16(t[2:]))
	flags := t[13]
	return src, dst, binary.BigEndian.Uint32(t[4:]), flags&0x02 != 0, flags&0x10 != 0, t[doff:], true
}

func ipv6(b []byte) string {
	parts := make([]string, 8)
	for i := range parts {
		parts[i] = fmt.Sprintf("%x", binary.BigEndian.Uint16(b[2*i:]))
	}
	return strings.Join(parts, ":")
}
