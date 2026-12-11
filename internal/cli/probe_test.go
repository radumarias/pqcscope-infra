// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProbeNeedsTargets(t *testing.T) {
	if _, err := run(t, "probe"); err == nil || !strings.Contains(err.Error(), "nothing is probed by default") {
		t.Fatalf("err = %v", err)
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "probe-targets.yaml")
	if err := os.WriteFile(f, []byte("targets:\n  - {protocol: tls, host: 127.0.0.1, port: 1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "probe", "--targets", f); err == nil || !strings.Contains(err.Error(), "no targets") {
		t.Fatalf("unconfirmed-only file: err = %v", err)
	}
	if err := os.WriteFile(f, []byte("targets:\n  - {protocol: tls, host: 10.0.0.0/8, confirmed: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "probe", "--targets", f); err == nil || !strings.Contains(err.Error(), "CIDR") {
		t.Fatalf("CIDR: err = %v", err)
	}
	if _, err := run(t, "probe", "--target", "tls://*.example.com"); err == nil {
		t.Fatal("wildcard target accepted")
	}
}

// TestProbeLocal probes a TLS server on 127.0.0.1 that only does X25519.
func TestProbeLocal(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe.test.invalid"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		CurvePreferences: []tls.CurveID{tls.X25519}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	out, err := run(t, "probe", "--target", "tls://"+ln.Addr().String(), "--fail-on", "high", "--timeout", "5s")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !strings.Contains(out, "classical") || !strings.Contains(out, "probe-tls-classical") {
		t.Errorf("output:\n%s", out)
	}
}

func TestScanEmitTargets(t *testing.T) {
	dir := t.TempDir()
	conf := "server {\n  listen 443 ssl;\n  server_name api.example.com;\n  ssl_ecdh_curve X25519;\n}\n"
	if err := os.MkdirAll(filepath.Join(dir, "nginx"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nginx", "site.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	emit := filepath.Join(t.TempDir(), "candidates.yaml")
	out, err := run(t, "scan", dir, "--emit-targets", emit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Probe-target candidates: 1 (high 1, medium 0, low 0)") {
		t.Errorf("text:\n%s", out)
	}
	b, err := os.ReadFile(emit)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"host: api.example.com", "dedupeKey: tls|api.example.com|443|api.example.com", "nginx-ssl-ecdh-curve-classical-only@nginx/site.conf:4"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("candidates file lacks %q:\n%s", want, b)
		}
	}
}
