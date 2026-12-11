// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/radumarias/pqcscope-infra/internal/targets"
)

// Every test server listens on 127.0.0.1 only; the probe is never pointed at
// the network.

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test.invalid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"probe.test.invalid"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func local(t *testing.T, ln net.Listener, protocol string) targets.Target {
	t.Helper()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	return targets.Target{Protocol: protocol, Host: "127.0.0.1", Port: port, SNI: "probe.test.invalid", Confirmed: true}
}

func tlsServer(t *testing.T, cfg *tls.Config) targets.Target {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return local(t, ln, "tls")
}

func TestTLSRatings(t *testing.T) {
	cert := testCert(t)
	cases := []struct {
		name   string
		cfg    *tls.Config
		rating string
		rule   string
	}{
		{"default", &tls.Config{}, PQPreferred, ""},
		{"classical", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, Classical, "probe-tls-classical"},
		{"pq-required", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, PQRequired, ""},
		{"tls12", &tls.Config{MaxVersion: tls.VersionTLS12}, Classical, "probe-tls-classical"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.cfg.Certificates = []tls.Certificate{cert}
			tg := tlsServer(t, c.cfg)
			r := TLS(context.Background(), tg, Options{Timeout: 5 * time.Second})
			if r.Rating != c.rating {
				t.Fatalf("rating = %q (%+v), want %q", r.Rating, r, c.rating)
			}
			fs := Findings([]Result{r})
			if c.rule == "" && len(fs) != 0 || c.rule != "" && (len(fs) != 1 || fs[0].RuleID != c.rule) {
				t.Fatalf("findings = %+v, want %q", fs, c.rule)
			}
			for _, f := range fs {
				if err := f.Finding.Validate(); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

func TestPQOfferedFinding(t *testing.T) {
	r := Result{Target: targets.Target{Protocol: "tls", Host: "127.0.0.1", Port: 1, Confirmed: true}, Rating: PQOffered, Group: "x25519", Version: "TLS 1.3"}
	fs := Findings([]Result{r})
	if len(fs) != 1 || fs[0].RuleID != "probe-tls-hybrid-not-preferred" || fs[0].Severity != "low" {
		t.Fatalf("findings = %+v", fs)
	}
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

func sshServer(t *testing.T, kex []string, got chan<- string) targets.Target {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write(kexinitStream("SSH-2.0-OpenSSH_9.6", kex))
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	return local(t, ln, "ssh")
}

func TestSSH(t *testing.T) {
	cases := []struct {
		kex    []string
		rating string
		rule   bool
	}{
		{[]string{"curve25519-sha256", "ecdh-sha2-nistp256"}, Classical, true},
		{[]string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com"}, PQOffered, false},
		{[]string{"mlkem768x25519-sha256", "curve25519-sha256"}, PQPreferred, false},
	}
	for _, c := range cases {
		got := make(chan string, 1)
		tg := sshServer(t, c.kex, got)
		tg.SNI = ""
		r := SSH(context.Background(), tg, Options{Timeout: 5 * time.Second})
		if r.Rating != c.rating {
			t.Errorf("%v: rating = %q (%+v), want %q", c.kex, r.Rating, r, c.rating)
		}
		if fs := Findings([]Result{r}); (len(fs) == 1) != c.rule {
			t.Errorf("%v: findings = %+v", c.kex, fs)
		}
		// The probe sends only its identification line, never a KEXINIT.
		if sent := <-got; sent != "SSH-2.0-pqcscope_infra_probe\r\n" {
			t.Errorf("probe sent %q", sent)
		}
	}
}

func TestRunRejectsUnconfirmed(t *testing.T) {
	dialed := false
	o := Options{Dial: func(context.Context, string, string) (net.Conn, error) { dialed = true; return nil, io.EOF }}
	rs := Run(context.Background(), []targets.Target{
		{Protocol: "tls", Host: "127.0.0.1", Port: 443},
		{Protocol: "tls", Host: "10.0.0.0/8", Port: 443, Confirmed: true},
	}, o)
	if dialed || len(rs) != 2 || rs[0].Rating != Failed || rs[1].Rating != Failed {
		t.Fatalf("dialed = %v, results = %+v", dialed, rs)
	}
}

func TestConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tg := local(t, ln, "tls")
	ln.Close()
	if r := TLS(context.Background(), tg, Options{Timeout: 2 * time.Second}); r.Rating != Failed || r.Error == "" {
		t.Fatalf("result = %+v", r)
	}
}
