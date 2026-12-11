// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tests in this file build throwaway keys and certificates at run time, so
// no key material is committed for them. Nothing here is written outside
// t.TempDir().

var testSerial int64

func newSerial() *big.Int {
	testSerial++
	return big.NewInt(testSerial)
}

type testCert struct {
	der  []byte
	cert *x509.Certificate
	key  crypto.Signer
}

func (c testCert) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der}))
}

func p256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// issue creates a certificate. A nil parent makes it self-signed.
func issue(t *testing.T, cn string, ca bool, key crypto.Signer, parent *testCert) testCert {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"pqcscope throwaway test"}},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
		BasicConstraintsValid: true,
		IsCA:                  ca,
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.DNSNames = []string{"leaf.test.invalid"}
	}
	signer, signerCert := key, tmpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{der: der, cert: c, key: key}
}

// bundleBuilder concatenates PEM blocks and records the 1-based line of each
// BEGIN line, as a CA bundle file would have them.
type bundleBuilder struct {
	sb    strings.Builder
	lines map[string]int
}

func (b *bundleBuilder) add(name, block string) {
	if b.lines == nil {
		b.lines = map[string]int{}
	}
	b.lines[name] = 1 + strings.Count(b.sb.String(), "\n")
	b.sb.WriteString(block)
	if !strings.HasSuffix(block, "\n") {
		b.sb.WriteString("\n")
	}
}

func resultsAt(r Report, path string) map[int][]string {
	m := map[int][]string{}
	for _, f := range r.Results {
		if f.File == path {
			m[f.Line] = append(m[f.Line], f.RuleID)
		}
	}
	return m
}

func hasRule(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// TestP256CAInBundle is the main matrix for the P-256 CA check: one bundle
// with every case in a known order, so each finding must land on the line of
// its own BEGIN CERTIFICATE block.
func TestP256CAInBundle(t *testing.T) {
	root := issue(t, "Throwaway P-256 Root", true, p256Key(t), nil)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384CA := issue(t, "Throwaway P-384 CA", true, p384Key, nil)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaCA := issue(t, "Throwaway RSA CA", true, rsaKey, nil)
	leaf := issue(t, "Throwaway P-256 Leaf", false, p256Key(t), &root)
	inter := issue(t, "Throwaway P-256 Intermediate", true, p256Key(t), &root)
	ecPriv, err := x509.MarshalECPrivateKey(p256Key(t))
	if err != nil {
		t.Fatal(err)
	}

	var b bundleBuilder
	b.add("comment", "# throwaway bundle for tests\n\n")
	b.add("root", root.pem())
	b.add("p384", p384CA.pem())
	b.add("rsa", rsaCA.pem())
	b.add("leaf", leaf.pem())
	// Armour that is not base64, then valid base64 that is not a certificate.
	b.add("badbase64", "-----BEGIN CERTIFICATE-----\nthis is !!! not base64\n-----END CERTIFICATE-----\n")
	b.add("baddner", "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n")
	b.add("inter", inter.pem())
	// A P-256 private key: this rule must not fire on it.
	b.add("privkey", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecPriv})))
	// A truncated block at the end of the file.
	b.add("truncated", "-----BEGIN CERTIFICATE-----\nMIIB")

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "chain.ca-bundle"), []byte(b.sb.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := resultsAt(rep, "chain.ca-bundle")

	for _, name := range []string{"root", "inter"} {
		if line := b.lines[name]; !hasRule(at[line], RuleP256CA) {
			t.Errorf("%s (line %d): %s not raised, got %v", name, line, RuleP256CA, at[line])
		}
	}
	for _, f := range rep.Results {
		if f.RuleID != RuleP256CA {
			continue
		}
		switch f.Line {
		case b.lines["root"]:
			if f.Severity != "critical" {
				t.Errorf("self-signed P-256 root severity = %s, want critical", f.Severity)
			}
		case b.lines["inter"]:
			if f.Severity != "high" {
				t.Errorf("P-256 intermediate severity = %s, want high", f.Severity)
			}
		default:
			t.Errorf("%s raised at unexpected line %d: %s", RuleP256CA, f.Line, f.Message)
		}
		if f.OID != "1.2.840.10045.3.1.7" || f.Algorithm != "P-256" {
			t.Errorf("P-256 CA finding algorithm %q OID %q", f.Algorithm, f.OID)
		}
		if !strings.Contains(f.Message, "2027-03-15") || !strings.Contains(f.Message, "Chrome intends to stop trusting") {
			t.Errorf("message lacks the Chrome cutoff: %s", f.Message)
		}
	}

	// P-384 and RSA CAs are quantum-vulnerable CAs, but not P-256 CAs.
	for _, name := range []string{"p384", "rsa"} {
		ids := at[b.lines[name]]
		if hasRule(ids, RuleP256CA) {
			t.Errorf("%s CA must not raise %s", name, RuleP256CA)
		}
		if !hasRule(ids, RuleQVCA) {
			t.Errorf("%s CA should raise %s, got %v", name, RuleQVCA, ids)
		}
	}
	// A P-256 leaf is not a CA: softer rule only.
	if ids := at[b.lines["leaf"]]; hasRule(ids, RuleP256CA) || !hasRule(ids, RuleQVLeaf) {
		t.Errorf("P-256 leaf: got %v, want only %s", ids, RuleQVLeaf)
	}
	// A private key is not assessed by this rule.
	if ids := at[b.lines["privkey"]]; hasRule(ids, RuleP256CA) || !hasRule(ids, RulePrivateKey) {
		t.Errorf("P-256 private key: got %v, want only %s", ids, RulePrivateKey)
	}

	// Malformed blocks are reported as not assessed with their own line, and do
	// not hide the certificate after them.
	skipLines := map[int]bool{}
	for _, s := range rep.Skipped {
		if s.Path == "chain.ca-bundle" {
			skipLines[s.Line] = true
		}
	}
	for _, name := range []string{"badbase64", "baddner", "truncated"} {
		if !skipLines[b.lines[name]] {
			t.Errorf("%s (line %d) not listed as not assessed; skipped = %+v", name, b.lines[name], rep.Skipped)
		}
	}
	if got := len(rep.Items); got != 6 {
		t.Errorf("items = %d, want 6 (root, P-384 CA, RSA CA, leaf, intermediate, private key): %+v", got, rep.Items)
	}
	// Every item records the line of its BEGIN block.
	for _, it := range rep.Items {
		if it.Line < 1 {
			t.Errorf("%s: item without a line: %+v", it.Path, it)
		}
	}
}

// TestP256CAFileKinds checks which files are looked at: the extensions named in
// the plan, plus PEM pasted into other text files, and nothing else.
func TestP256CAFileKinds(t *testing.T) {
	root := issue(t, "Throwaway P-256 Root", true, p256Key(t), nil)
	pemText := root.pem()
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"a.pem", "b.crt", "c.cer", "d.ca-bundle"} {
		write(name, []byte(pemText))
	}
	write("e.der", root.der)
	write("deploy.yaml", []byte("tls:\n  ca: |\n"+indent(pemText, "    ")))
	// Not looked at: a binary file, and a text file without a PEM marker.
	write("f.bin", append([]byte{0, 1, 2, 3}, pemText...))
	write("g.txt", []byte("no certificate here\n"))
	// Not entered: .git, node_modules and .terraform, as for the config scan.
	write(".git/h.pem", []byte(pemText))
	write("node_modules/x/i.pem", []byte(pemText))
	write(".terraform/j.pem", []byte(pemText))

	rep, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	flagged := map[string]int{}
	for _, f := range rep.Results {
		if f.RuleID == RuleP256CA {
			flagged[f.File] = f.Line
		}
	}
	for _, want := range []string{"a.pem", "b.crt", "c.cer", "d.ca-bundle", "e.der", "deploy.yaml"} {
		if _, ok := flagged[want]; !ok {
			t.Errorf("%s: P-256 CA not flagged (flagged: %v)", want, flagged)
		}
	}
	if flagged["deploy.yaml"] != 3 {
		t.Errorf("deploy.yaml: BEGIN line = %d, want 3", flagged["deploy.yaml"])
	}
	for _, not := range []string{"f.bin", "g.txt", ".git/h.pem", "node_modules/x/i.pem", ".terraform/j.pem"} {
		if _, ok := flagged[not]; ok {
			t.Errorf("%s must not be scanned", not)
		}
	}
}

func indent(s, prefix string) string {
	var out strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l != "" {
			out.WriteString(prefix + l)
		}
	}
	return out.String()
}

// TestWalkLimits covers the limits shared with the nginx and sshd scan: depth,
// file count, and the 1 MiB file size.
func TestWalkLimits(t *testing.T) {
	root := issue(t, "Throwaway P-256 Root", true, p256Key(t), nil)
	pemText := []byte(root.pem())

	t.Run("depth", func(t *testing.T) {
		dir := t.TempDir()
		deep := filepath.Join(dir, "a", "b", "c")
		if err := os.MkdirAll(deep, 0o755); err != nil {
			t.Fatal(err)
		}
		must := func(p string) {
			if err := os.WriteFile(p, pemText, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		must(filepath.Join(dir, "a", "ok.pem"))
		must(filepath.Join(deep, "deep.pem"))
		old := maxDepth
		maxDepth = 2
		defer func() { maxDepth = old }()
		rep, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Items) != 1 || rep.Items[0].Path != "a/ok.pem" {
			t.Fatalf("items = %+v", rep.Items)
		}
		var noted bool
		for _, s := range rep.Skipped {
			noted = noted || (s.Path == "a/b/c" && strings.Contains(s.Reason, "deeper than 2"))
		}
		if !noted {
			t.Errorf("depth cut-off not listed as not assessed: %+v", rep.Skipped)
		}
	})

	t.Run("file count", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < 5; i++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%d.pem", i)), pemText, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		old := maxFiles
		maxFiles = 3
		defer func() { maxFiles = old }()
		rep, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Items) != 3 {
			t.Fatalf("items = %d, want 3", len(rep.Items))
		}
		var noted bool
		for _, s := range rep.Skipped {
			noted = noted || strings.Contains(s.Reason, "walk stopped after 3 files")
		}
		if !noted {
			t.Errorf("early stop not listed as not assessed: %+v", rep.Skipped)
		}
	})

	t.Run("size", func(t *testing.T) {
		dir := t.TempDir()
		// One byte over 1 MiB: not read, even though it starts with a real cert.
		big := append(append([]byte{}, pemText...), make([]byte, 1<<20)...)
		for i := len(pemText); i < len(big); i++ {
			big[i] = '#'
		}
		if err := os.WriteFile(filepath.Join(dir, "big.ca-bundle"), big, 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Items) != 0 || len(rep.Skipped) != 1 || !strings.Contains(rep.Skipped[0].Reason, "larger than 1 MiB") {
			t.Fatalf("items %v skipped %v", rep.Items, rep.Skipped)
		}
	})

	t.Run("blocks per file", func(t *testing.T) {
		dir := t.TempDir()
		var sb strings.Builder
		for i := 0; i < maxBlocksPerFile+5; i++ {
			sb.WriteString("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
		}
		if err := os.WriteFile(filepath.Join(dir, "junk.pem"), []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		rep, err := Scan(dir)
		if err != nil {
			t.Fatal(err)
		}
		last := rep.Skipped[len(rep.Skipped)-1]
		if len(rep.Skipped) != maxBlocksPerFile+1 || !strings.Contains(last.Reason, "more than") {
			t.Fatalf("skipped = %d, last %+v", len(rep.Skipped), last)
		}
	})
}

// TestMalformedPEMNeverCrashes feeds truncations and corruptions of a real
// certificate to the scanner: it must return, not panic.
func TestMalformedPEMNeverCrashes(t *testing.T) {
	root := issue(t, "Throwaway P-256 Root", true, p256Key(t), nil)
	good := []byte(root.pem())
	dir := t.TempDir()
	var cases [][]byte
	for _, n := range []int{0, 1, 10, 27, 28, 40, 100, len(good) / 2, len(good) - 30, len(good) - 1} {
		cases = append(cases, good[:n])
	}
	flipped := append([]byte(nil), good...)
	for i := 40; i < len(flipped)-40; i += 7 {
		flipped[i] = '!'
	}
	cases = append(cases, flipped, []byte("-----BEGIN CERTIFICATE-----"), []byte("-----BEGIN -----\n-----END -----\n"),
		[]byte("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n"), append([]byte("\xff\xfe"), good...))
	for i, c := range cases {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("case%02d.pem", i)), c, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Results {
		if f.RuleID == RuleP256CA && !strings.HasPrefix(f.File, "case") {
			t.Errorf("unexpected finding %+v", f)
		}
	}
}
