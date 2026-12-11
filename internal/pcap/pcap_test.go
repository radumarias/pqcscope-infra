// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package pcap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// recorder captures what each side writes.
type recorder struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.buf.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pcap.test.invalid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"pcap.test.invalid"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a TLS handshake over a loopback TCP connection (kernel
// buffered, unlike net.Pipe, so simultaneous writes such as the TLS 1.3
// dummy ChangeCipherSpec cannot deadlock) and returns both streams. It
// listens on 127.0.0.1 only and never touches the network.
func handshake(t *testing.T, server *tls.Config, client *tls.Config) (cs, ss []byte) {
	t.Helper()
	server = server.Clone()
	server.SessionTicketsDisabled = true
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		r   *recorder
		err error
	}
	done := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- res{err: err}
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		sr := &recorder{Conn: c}
		done <- res{r: sr, err: tls.Server(sr, server).Handshake()}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	cr := &recorder{Conn: c}
	if err := tls.Client(cr, client).Handshake(); err != nil {
		t.Fatal(err)
	}
	sv := <-done
	if sv.err != nil {
		t.Fatal(sv.err)
	}
	return bytes.Clone(cr.buf.Bytes()), bytes.Clone(sv.r.buf.Bytes())
}

type pkt struct {
	src, dst     [4]byte
	sport, dport uint16
	seq          uint32
	syn, ack     bool
	payload      []byte
}

func segments(cs, ss []byte, mss int) []pkt {
	c, s := [4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}
	out := []pkt{{src: c, dst: s, sport: 51000, dport: 443, seq: 1000, syn: true},
		{src: s, dst: c, sport: 443, dport: 51000, seq: 5000, syn: true, ack: true}}
	add := func(src, dst [4]byte, sp, dp uint16, isn uint32, b []byte) {
		for off := 0; off < len(b); off += mss {
			end := min(off+mss, len(b))
			out = append(out, pkt{src: src, dst: dst, sport: sp, dport: dp, seq: isn + 1 + uint32(off), ack: true, payload: b[off:end]})
		}
	}
	add(c, s, 51000, 443, 1000, cs)
	add(s, c, 443, 51000, 5000, ss)
	return out
}

func frame(p pkt) []byte {
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], p.sport)
	binary.BigEndian.PutUint16(tcp[2:], p.dport)
	binary.BigEndian.PutUint32(tcp[4:], p.seq)
	tcp[12] = 5 << 4
	if p.syn {
		tcp[13] |= 0x02
	}
	if p.ack {
		tcp[13] |= 0x10
	}
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(20+20+len(p.payload)))
	ip[8], ip[9] = 64, 6
	copy(ip[12:], p.src[:])
	copy(ip[16:], p.dst[:])
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:], 0x0800)
	return append(append(append(eth, ip...), tcp...), p.payload...)
}

func writePcap(ps []pkt) []byte {
	var b bytes.Buffer
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 65535)
	binary.LittleEndian.PutUint32(h[20:], 1)
	b.Write(h)
	for _, p := range ps {
		f := frame(p)
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(f)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(f)))
		b.Write(rec)
		b.Write(f)
	}
	return b.Bytes()
}

func block(typ uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body))
	out := make([]byte, 8)
	binary.LittleEndian.PutUint32(out, typ)
	binary.LittleEndian.PutUint32(out[4:], n)
	out = append(out, body...)
	tail := make([]byte, 4)
	binary.LittleEndian.PutUint32(tail, n)
	return append(out, tail...)
}

func writePcapng(ps []pkt) []byte {
	shb := make([]byte, 16)
	binary.LittleEndian.PutUint32(shb, 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shb[4:], 1)
	for i := 8; i < 16; i++ {
		shb[i] = 0xff
	}
	out := block(0x0a0d0d0a, shb)
	idb := make([]byte, 8)
	binary.LittleEndian.PutUint16(idb, 1)
	binary.LittleEndian.PutUint32(idb[4:], 65535)
	out = append(out, block(1, idb)...)
	for _, p := range ps {
		f := frame(p)
		epb := make([]byte, 20)
		binary.LittleEndian.PutUint32(epb[12:], uint32(len(f)))
		binary.LittleEndian.PutUint32(epb[16:], uint32(len(f)))
		out = append(out, block(6, append(epb, f...))...)
	}
	return out
}

func kexinitStream(banner string, kex []string) []byte {
	payload := []byte{20}
	payload = append(payload, make([]byte, 16)...)
	name := func(s string) {
		l := make([]byte, 4)
		binary.BigEndian.PutUint32(l, uint32(len(s)))
		payload = append(append(payload, l...), s...)
	}
	name(strings.Join(kex, ","))
	for i := 0; i < 9; i++ {
		name("none")
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	pk := make([]byte, 5)
	binary.BigEndian.PutUint32(pk, uint32(1+len(payload)+pad))
	pk[4] = byte(pad)
	pk = append(append(pk, payload...), make([]byte, pad)...)
	return append([]byte(banner+"\r\n"), pk...)
}

func analyzeOne(t *testing.T, capture []byte) []string {
	t.Helper()
	var got []string
	for _, r := range Analyze("cap.pcap", capture) {
		got = append(got, r.RuleID+" "+r.Algorithm)
		if r.RuleID != "rating-pq-on" {
			if err := r.Finding.Validate(); err != nil {
				t.Errorf("%v", err)
			}
		}
	}
	return got
}

func TestTLS(t *testing.T) {
	cert := testCert(t)
	client := &tls.Config{InsecureSkipVerify: true, ServerName: "pcap.test.invalid"}
	cases := []struct {
		name   string
		server *tls.Config
		want   string
	}{
		{"hybrid", &tls.Config{Certificates: []tls.Certificate{cert}}, "rating-pq-on X25519MLKEM768"},
		{"classical", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}}, "pcap-tls-classical-key-exchange X25519"},
		{"p256-hrr", &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.CurveP256}}, "pcap-tls-classical-key-exchange P-256"},
		{"tls12", &tls.Config{Certificates: []tls.Certificate{cert}, MaxVersion: tls.VersionTLS12}, "pcap-tls-classical-key-exchange X25519"},
	}
	for _, c := range cases {
		cs, ss := handshake(t, c.server, client)
		for fname, capture := range map[string][]byte{"pcap": writePcap(segments(cs, ss, 1400)), "pcapng": writePcapng(segments(cs, ss, 536))} {
			got := analyzeOne(t, capture)
			if len(got) != 1 || got[0] != c.want {
				t.Errorf("%s/%s: got %q, want %q", c.name, fname, got, c.want)
			}
		}
	}
}

func TestTLSOutOfOrderAndClientDetails(t *testing.T) {
	cert := testCert(t)
	cs, ss := handshake(t, &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519}},
		&tls.Config{InsecureSkipVerify: true, ServerName: "pcap.test.invalid"})
	ps := segments(cs, ss, 300)
	for i, j := 2, len(ps)-1; i < j; i, j = i+1, j-1 { // reverse the data segments
		ps[i], ps[j] = ps[j], ps[i]
	}
	ps = append(ps, ps[3]) // a retransmission
	hs, err := Read(writePcap(ps))
	if err != nil || len(hs) != 1 {
		t.Fatalf("handshakes = %d, err = %v", len(hs), err)
	}
	h := hs[0]
	if h.SNI != "pcap.test.invalid" || h.Client != "10.0.0.1:51000" || h.Server != "10.0.0.2:443" || !h.ClientOffered || h.Group != "x25519" {
		t.Errorf("handshake = %+v", h)
	}
}

func TestSSH(t *testing.T) {
	cases := []struct {
		client, server []string
		want           string
	}{
		{[]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"curve25519-sha256", "ecdh-sha2-nistp256"}, "pcap-ssh-classical-key-exchange curve25519-sha256"},
		{[]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"sntrup761x25519-sha512", "mlkem768x25519-sha256", "curve25519-sha256"}, "rating-pq-on mlkem768x25519-sha256"},
	}
	for _, c := range cases {
		cs := kexinitStream("SSH-2.0-OpenSSH_10.0", c.client)
		ss := kexinitStream("SSH-2.0-OpenSSH_9.6", c.server)
		ps := segments(cs, ss, 1400)
		for i := range ps {
			if ps[i].dport == 443 {
				ps[i].dport = 22
			} else {
				ps[i].sport = 22
			}
		}
		got := analyzeOne(t, writePcap(ps))
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("not a capture"), append([]byte{0xd4, 0xc3, 0xb2, 0xa1}, make([]byte, 40)...), {0x0a, 0x0d, 0x0d, 0x0a, 0xff, 0xff, 0xff, 0xff}} {
		_ = Analyze("x.pcap", b) // must not panic
	}
	if IsCapture([]byte("text")) {
		t.Error("IsCapture(text)")
	}
}
