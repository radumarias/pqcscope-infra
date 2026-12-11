// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/scan"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const fixtures = "../../testdata/certs"

func scanFixtures(t *testing.T) Report {
	t.Helper()
	r, err := Scan(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(t *testing.T, r Report, path string) Item {
	t.Helper()
	for _, it := range r.Items {
		if it.Path == path {
			return it
		}
	}
	t.Fatalf("no item for %s", path)
	return Item{}
}

func rulesFor(r Report, path string) []string {
	var ids []string
	for _, f := range r.Results {
		if f.File == path {
			ids = append(ids, f.RuleID)
		}
	}
	return ids
}

func sevOf(t *testing.T, r Report, path, rule string) string {
	t.Helper()
	for _, f := range r.Results {
		if f.File == path && f.RuleID == rule {
			return f.Severity
		}
	}
	t.Fatalf("%s: rule %s not raised (got %v)", path, rule, rulesFor(r, path))
	return ""
}

func TestInventoryKindsAndAlgorithms(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	cases := []struct {
		path string
		kind Kind
		alg  string
		bits int
		fmt  string
	}{
		{"p256-root-ca.pem", KindCertificate, "P-256", 256, "pem"},
		{"p384-leaf.cer", KindCertificate, "P-384", 384, "der"},
		{"rsa2048-leaf.pem", KindCertificate, "RSA", 2048, "pem"},
		{"ed25519-leaf.pem", KindCertificate, "Ed25519", 256, "pem"},
		{"mldsa65-leaf.pem", KindCertificate, "ML-DSA-65", 0, "pem"},
		{"p256-public.pub", KindPublicKey, "P-256", 256, "pem"},
		{"rsa2048-public.pub", KindPublicKey, "RSA", 2048, "pem"},
		{"ssh/id_rsa.pub", KindPublicKey, "RSA", 2048, "openssh"},
		{"ssh/id_ed25519.pub", KindPublicKey, "Ed25519", 256, "openssh"},
		{"mlkem768-public.pub", KindPublicKey, "ML-KEM-768", 0, "pem"},
		{"p256-private.key", KindPrivateKey, "P-256", 256, "pem"},
		{"p384-sec1-private.key", KindPrivateKey, "P-384", 384, "pem"},
		{"rsa2048-pkcs1-private.key", KindPrivateKey, "RSA", 2048, "pem"},
		{"rsa2048-private.der", KindPrivateKey, "RSA", 2048, "der"},
		{"ed25519-private.key", KindPrivateKey, "Ed25519", 256, "pem"},
		{"ssh/id_ed25519", KindPrivateKey, "Ed25519", 256, "pem"},
		{"p256-intermediate.crl", KindCRL, "n/a", 0, "pem"},
		{"p256-root.crl.der", KindCRL, "n/a", 0, "der"},
	}
	for _, tc := range cases {
		it := find(t, r, tc.path)
		if it.Kind != tc.kind || it.Format != tc.fmt {
			t.Errorf("%s: kind %s format %s, want %s %s", tc.path, it.Kind, it.Format, tc.kind, tc.fmt)
		}
		if it.Kind != KindCRL && (it.Algorithm != tc.alg || it.KeyBits != tc.bits) {
			t.Errorf("%s: algorithm %q bits %d, want %q %d", tc.path, it.Algorithm, it.KeyBits, tc.alg, tc.bits)
		}
		if (tc.alg == "P-256" || tc.alg == "P-384") && it.Curve != tc.alg {
			t.Errorf("%s: curve %q, want %s", tc.path, it.Curve, tc.alg)
		}
	}
	c := r.Counts()
	if c[KindCertificate] != 12 || c[KindPublicKey] != 6 || c[KindPrivateKey] != 8 || c[KindCRL] != 2 {
		t.Errorf("counts = %v", c)
	}
}

func TestCertificateMetadata(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	root := find(t, r, "p256-root-ca.pem")
	if root.Subject != "CN=pqcscope test P-256 Root CA,O=pqcscope test fixture" || root.Issuer != root.Subject {
		t.Errorf("subject/issuer = %q / %q", root.Subject, root.Issuer)
	}
	if !root.NotAfter.Equal(time.Date(2036, 12, 31, 0, 0, 0, 0, time.UTC)) || root.Line != 1 {
		t.Errorf("not-after %v line %d", root.NotAfter, root.Line)
	}
	if !root.IsCA || !root.SelfSigned {
		t.Errorf("root: IsCA=%v SelfSigned=%v", root.IsCA, root.SelfSigned)
	}
	inter := find(t, r, "p256-intermediate-ca.crt")
	if !inter.IsCA || inter.SelfSigned || !strings.Contains(inter.Issuer, "Root CA") {
		t.Errorf("intermediate: %+v", inter)
	}
	if got := find(t, r, "p256-root-ca.pem").OID; got != "1.2.840.10045.3.1.7" {
		t.Errorf("P-256 OID = %q", got)
	}
}

func TestP256CARule(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	if got := sevOf(t, r, "p256-root-ca.pem", RuleP256CA); got != "critical" {
		t.Errorf("self-signed P-256 root severity = %s, want critical", got)
	}
	if got := sevOf(t, r, "p256-intermediate-ca.crt", RuleP256CA); got != "high" {
		t.Errorf("P-256 intermediate severity = %s, want high", got)
	}
	// A hand-built v1 self-signed root has no extensions and still counts as a CA.
	if got := sevOf(t, r, "p256-v1-root.der", RuleP256CA); got != "critical" {
		t.Errorf("v1 self-signed P-256 root severity = %s, want critical", got)
	}
	for _, p := range []string{"p256-leaf.pem", "p256-selfsigned-leaf.pem", "p384-leaf.cer", "rsa3072-root-ca.pem", "embedded/values.yaml"} {
		for _, id := range rulesFor(r, p) {
			if id == RuleP256CA {
				t.Errorf("%s must not raise %s", p, RuleP256CA)
			}
		}
	}
	for _, f := range r.Results {
		if f.RuleID != RuleP256CA {
			continue
		}
		if !strings.Contains(f.Message, ChromeP256Note) {
			t.Errorf("%s: message lacks the Chrome note: %s", f.File, f.Message)
		}
		if !strings.Contains(f.Recommendation, SourceChrome) {
			t.Errorf("%s: recommendation lacks the source URL", f.File)
		}
		if f.Category != category.QuantumVulnerable || f.Verdict != verdict.Broken || f.Priority != "ecdsa-p256" {
			t.Errorf("%s: category %s verdict %s priority %s", f.File, f.Category, f.Verdict, f.Priority)
		}
		if f.OID != "1.2.840.10045.3.1.7" {
			t.Errorf("%s: OID %q", f.File, f.OID)
		}
		if err := f.Finding.Validate(); err != nil {
			t.Errorf("%s: %v", f.File, err)
		}
	}
}

func TestLeafRules(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	for _, p := range []string{"p256-leaf.pem", "rsa2048-leaf.pem", "ed25519-leaf.pem", "p384-leaf.cer", "p256-selfsigned-leaf.pem"} {
		if got := sevOf(t, r, p, RuleQVLeaf); got != "medium" {
			t.Errorf("%s: leaf severity %s", p, got)
		}
	}
	if got := sevOf(t, r, "rsa3072-root-ca.pem", RuleQVCA); got != "medium" {
		t.Errorf("RSA CA severity %s", got)
	}
}

func TestWording(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	var seen int
	for _, f := range r.Results {
		text := strings.ToLower(f.Message + " " + f.Recommendation)
		if strings.Contains(text, "classically broken") || strings.Contains(text, "broken classically") {
			t.Errorf("%s %s: must not say classically broken: %s", f.File, f.RuleID, f.Message)
		}
		if f.Category == category.QuantumVulnerable {
			seen++
			if !strings.Contains(text, "classically secure, quantum-vulnerable") && f.RuleID != RuleP256CA {
				t.Errorf("%s %s: wording lacks 'classically secure, quantum-vulnerable': %s", f.File, f.RuleID, f.Message)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no quantum-vulnerable findings")
	}
	for _, ru := range Rules() {
		if strings.Contains(strings.ToLower(ru.Description), "classically broken") {
			t.Errorf("rule %s: must not say classically broken", ru.ID)
		}
	}
}

func TestNISTLifetimeRules(t *testing.T) {
	t.Parallel()
	mk := func(na time.Time, family string) Item {
		return Item{Kind: KindCertificate, Path: "c.pem", Algorithm: "RSA", Family: family, KeyBits: 3072, NotAfter: na, Subject: "CN=x"}
	}
	has := func(it Item, id string) bool {
		for _, f := range Evaluate(it) {
			if f.RuleID == id {
				return true
			}
		}
		return false
	}
	cases := []struct {
		name   string
		na     time.Time
		family string
		r2030  bool
		r2035  bool
	}{
		{"end of 2030", time.Date(2030, 12, 31, 23, 59, 59, 0, time.UTC), familyRSA, false, false},
		{"start of 2031", time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC), familyRSA, true, false},
		{"end of 2035", time.Date(2035, 12, 31, 23, 59, 59, 0, time.UTC), familyECDSA, true, false},
		{"start of 2036", time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC), familyEdDSA, false, true},
		{"2040 ML-DSA", time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC), familyMLDSA, false, false},
	}
	for _, tc := range cases {
		it := mk(tc.na, tc.family)
		if got := has(it, RuleNIST2030); got != tc.r2030 {
			t.Errorf("%s: 2030 rule = %v, want %v", tc.name, got, tc.r2030)
		}
		if got := has(it, RuleNIST2035); got != tc.r2035 {
			t.Errorf("%s: 2035 rule = %v, want %v", tc.name, got, tc.r2035)
		}
	}
}

func TestNISTRulesOnFixtures(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	if got := sevOf(t, r, "rsa2048-leaf.pem", RuleNIST2030); got != "medium" {
		t.Errorf("2031 expiry: %s", got)
	}
	if got := sevOf(t, r, "ed25519-leaf.pem", RuleNIST2035); got != "high" {
		t.Errorf("2040 expiry: %s", got)
	}
	for _, id := range rulesFor(r, "p256-leaf.pem") {
		if id == RuleNIST2030 || id == RuleNIST2035 {
			t.Errorf("2027 expiry must not raise %s", id)
		}
	}
	for _, id := range rulesFor(r, "mldsa65-leaf.pem") {
		if id == RuleNIST2035 {
			t.Error("ML-DSA must not be flagged against NIST IR 8547")
		}
	}
}

func TestPrivateKeysWarnHigh(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	for _, p := range []string{"p256-private.key", "p384-sec1-private.key", "rsa2048-pkcs1-private.key", "rsa2048-private.der", "ed25519-private.key", "ssh/id_ed25519", "encrypted-pkcs8.key", "embedded/values.yaml"} {
		if got := sevOf(t, r, p, RulePrivateKey); got != "high" {
			t.Errorf("%s: severity %s", p, got)
		}
	}
	enc := find(t, r, "encrypted-pkcs8.key")
	if !enc.Encrypted || enc.Algorithm != "unknown" {
		t.Errorf("encrypted key: %+v", enc)
	}
	for _, f := range r.Results {
		if f.RuleID == RulePrivateKey && f.Category != category.HardcodedKey {
			t.Errorf("%s: category %s", f.File, f.Category)
		}
	}
}

// TestNoKeyMaterialInOutput checks that no private-key bytes reach any report,
// and that the types cannot carry them.
func TestNoKeyMaterialInOutput(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	sarif, err := SARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{"text": string(Text(r)), "sarif": string(sarif)}

	var secrets []string
	privFiles := []string{"p256-private.key", "p384-sec1-private.key", "rsa2048-pkcs1-private.key", "rsa2048-private.der", "ed25519-private.key", "ssh/id_ed25519", "encrypted-pkcs8.key", "embedded/values.yaml"}
	for _, f := range privFiles {
		data, err := os.ReadFile(filepath.Join(fixtures, f))
		if err != nil {
			t.Fatal(err)
		}
		rest := data
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				break
			}
			if !strings.HasSuffix(b.Type, "PRIVATE KEY") {
				continue
			}
			for _, line := range strings.Split(base64.StdEncoding.EncodeToString(b.Bytes), "\n") {
				if len(line) >= 16 {
					secrets = append(secrets, line[:16])
				}
			}
			// Every 16-char window of the base64 body, to catch re-wrapped output.
			body := base64.StdEncoding.EncodeToString(b.Bytes)
			for i := 0; i+16 <= len(body); i += 8 {
				secrets = append(secrets, body[i:i+16])
			}
		}
		if filepath.Ext(f) == ".der" {
			body := base64.StdEncoding.EncodeToString(data)
			for i := 0; i+16 <= len(body); i += 8 {
				secrets = append(secrets, body[i:i+16])
			}
		}
	}
	if len(secrets) < 100 {
		t.Fatalf("only %d secret probes; fixtures changed?", len(secrets))
	}
	for name, out := range outputs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("%s output contains private key material %q", name, s)
			}
		}
		if strings.Contains(out, "PRIVATE KEY-----") || strings.Contains(out, "BEGIN") {
			t.Errorf("%s output contains a PEM marker", name)
		}
	}

	// Structural guarantee: no byte-slice fields on the public result types.
	for _, v := range []any{Item{}, Result{}, Skip{}} {
		rt := reflect.TypeOf(v)
		var walk func(reflect.Type, string)
		walk = func(ty reflect.Type, path string) {
			if ty.Kind() == reflect.Slice && ty.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s has a byte slice field", path)
			}
			if ty.Kind() == reflect.Struct {
				for i := 0; i < ty.NumField(); i++ {
					f := ty.Field(i)
					if f.Type == reflect.TypeOf(time.Time{}) {
						continue
					}
					walk(f.Type, path+"."+f.Name)
				}
			}
		}
		walk(rt, rt.Name())
	}
}

func TestEmbeddedPEMLines(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	var cert, key *Item
	for i := range r.Items {
		it := &r.Items[i]
		if it.Path != "embedded/values.yaml" {
			continue
		}
		switch it.Kind {
		case KindCertificate:
			cert = it
		case KindPrivateKey:
			key = it
		}
	}
	if cert == nil || key == nil {
		t.Fatal("expected a certificate and a private key in values.yaml")
	}
	if cert.Line != 4 || key.Line != 17 {
		t.Errorf("lines: cert %d key %d, want 4 and 17", cert.Line, key.Line)
	}
	if cert.Algorithm != "P-256" || key.Algorithm != "P-256" {
		t.Errorf("algorithms: %s %s", cert.Algorithm, key.Algorithm)
	}
}

func TestNotAssessed(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	want := map[string]string{
		"embedded/truncated.pem": "truncated or malformed",
		"keystores/fixture.p12":  "keystore",
	}
	for _, s := range r.Skipped {
		if w, ok := want[s.Path]; ok {
			if !strings.Contains(s.Reason, w) {
				t.Errorf("%s: reason %q", s.Path, s.Reason)
			}
			delete(want, s.Path)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing skips: %v", want)
	}
	for _, it := range r.Items {
		if strings.HasPrefix(it.Path, "embedded/no-pem") || it.Path == "keystores/fixture.p12" || it.Path == "embedded/truncated.pem" {
			t.Errorf("unexpected item for %s", it.Path)
		}
	}
}

func TestPQCInfoAndWeakRSA(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	for _, p := range []string{"mldsa65-leaf.pem", "mldsa65-public.pub", "mlkem768-public.pub"} {
		if got := sevOf(t, r, p, RulePQCInfo); got != "info" {
			t.Errorf("%s: %s", p, got)
		}
		for _, f := range r.Results {
			if f.File == p && f.RuleID != RulePQCInfo {
				t.Errorf("%s: unexpected rule %s", p, f.RuleID)
			}
		}
	}
	if got := sevOf(t, r, "rsa1024-weak.pem", RuleWeakRSA); got != "high" {
		t.Errorf("RSA-1024: %s", got)
	}
	for _, id := range rulesFor(r, "rsa2048-leaf.pem") {
		if id == RuleWeakRSA {
			t.Error("RSA-2048 must not be weak")
		}
	}
}

func TestCRLsAreInventoryOnly(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	for _, p := range []string{"p256-intermediate.crl", "p256-root.crl.der"} {
		if ids := rulesFor(r, p); len(ids) != 0 {
			t.Errorf("%s: unexpected findings %v", p, ids)
		}
	}
	if it := find(t, r, "p256-intermediate.crl"); !strings.Contains(it.Issuer, "Intermediate CA") {
		t.Errorf("CRL issuer %q", it.Issuer)
	}
}

func TestDeterministic(t *testing.T) {
	t.Parallel()
	a, b := scanFixtures(t), scanFixtures(t)
	if !bytes.Equal(Text(a), Text(b)) {
		t.Error("text output differs between runs")
	}
	sa, _ := SARIF(a)
	sb, _ := SARIF(b)
	if !bytes.Equal(sa, sb) {
		t.Error("SARIF output differs between runs")
	}
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("..", "..", "testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	norm := func(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }
	if norm(got) != norm(want) {
		t.Errorf("%s differs from golden (run: go test ./internal/certscan -update)\n--- got ---\n%s", name, got)
	}
}

func TestGoldenText(t *testing.T) { golden(t, "certs.txt", Text(scanFixtures(t))) }

func TestGoldenSARIF(t *testing.T) {
	b, err := SARIF(scanFixtures(t))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "certs.sarif.json", b)
}

func TestSARIFShape(t *testing.T) {
	t.Parallel()
	b, err := SARIF(scanFixtures(t))
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
			} `json:"results"`
			Invocations []struct {
				Notifications []struct {
					Message struct{ Text string } `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || log.Runs[0].Tool.Driver.Name != "pqcscope-infra" {
		t.Fatalf("bad header: %+v", log)
	}
	run := log.Runs[0]
	if len(run.Results) == 0 || len(run.Invocations[0].Notifications) != 2 {
		t.Fatalf("results %d notifications %d", len(run.Results), len(run.Invocations[0].Notifications))
	}
	for _, res := range run.Results {
		if run.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("ruleIndex mismatch for %s", res.RuleID)
		}
	}
}

func TestSingleFileAndGitDirAndSymlink(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile(filepath.Join(fixtures, "p256-root-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "x.pem"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(dir, "ca.pem"), filepath.Join(dir, "link.pem")); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 1 || r.Items[0].Path != "ca.pem" {
		t.Fatalf("items = %+v", r.Items)
	}
	one, err := Scan(filepath.Join(dir, "ca.pem"))
	if err != nil || len(one.Items) != 1 || one.Items[0].Path != "ca.pem" {
		t.Fatalf("single file: %+v %v", one.Items, err)
	}
	if _, err := Scan(filepath.Join(dir, "missing")); err == nil {
		t.Error("expected an error for a missing path")
	}
}

func TestOversizedCryptoFileIsReported(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "huge.pem"), bytes.Repeat([]byte("A"), scan.MaxFileSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "huge.txt"), bytes.Repeat([]byte("A"), scan.MaxFileSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Skipped) != 1 || r.Skipped[0].Path != "huge.pem" {
		t.Fatalf("skipped = %+v", r.Skipped)
	}
}

func TestStrayBeginMarkerInSourceIsQuiet(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte("var marker = \"-----BEGIN CERTIFICATE-----\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 0 || len(r.Skipped) != 0 {
		t.Fatalf("items %v skipped %v", r.Items, r.Skipped)
	}
}

func TestBinaryTextFileWithPEMTextIsIgnored(t *testing.T) {
	t.Parallel()
	src, _ := os.ReadFile(filepath.Join(fixtures, "p256-root-ca.pem"))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blob.bin"), append([]byte{0, 1, 2}, src...), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 0 {
		t.Fatalf("binary file produced items: %+v", r.Items)
	}
}

func sshStr(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

func TestSSHKeyBlobs(t *testing.T) {
	t.Parallel()
	pt := make([]byte, 65)
	ecdsaBlob := append(append(sshStr([]byte("ecdsa-sha2-nistp384")), sshStr([]byte("nistp384"))...), sshStr(pt)...)
	a, ok := sshKeyInfo(ecdsaBlob)
	if !ok || a.Curve != "P-384" || a.Family != familyECDSA {
		t.Errorf("ecdsa blob: %+v %v", a, ok)
	}
	if _, ok := sshKeyInfo([]byte{0, 0}); ok {
		t.Error("short blob must not parse")
	}
	skBlob := append(sshStr([]byte("sk-ssh-ed25519@openssh.com")), sshStr(make([]byte, 32))...)
	if a, ok := sshKeyInfo(skBlob); !ok || a.Name != "Ed25519" {
		t.Errorf("sk blob: %+v %v", a, ok)
	}
}

func TestOpenSSHPrivateEncryptedFlag(t *testing.T) {
	t.Parallel()
	pub := append(sshStr([]byte("ssh-ed25519")), sshStr(make([]byte, 32))...)
	mk := func(cipher string) []byte {
		b := []byte(opensshMagic)
		b = append(b, sshStr([]byte(cipher))...)
		b = append(b, sshStr([]byte("bcrypt"))...)
		b = append(b, sshStr(nil)...)
		b = binary.BigEndian.AppendUint32(b, 1)
		b = append(b, sshStr(pub)...)
		return append(b, sshStr(make([]byte, 16))...)
	}
	if a, enc, ok := parseOpenSSHPrivate(mk("aes256-ctr")); !ok || !enc || a.Name != "Ed25519" {
		t.Errorf("encrypted: %+v %v %v", a, enc, ok)
	}
	if _, enc, ok := parseOpenSSHPrivate(mk("none")); !ok || enc {
		t.Errorf("plain: enc=%v ok=%v", enc, ok)
	}
	if _, _, ok := parseOpenSSHPrivate([]byte("nope")); ok {
		t.Error("bad magic must not parse")
	}
}

func TestSeverityRankAndAtOrAbove(t *testing.T) {
	t.Parallel()
	if SeverityRank("Critical") != 4 || SeverityRank(" info ") != 0 || SeverityRank("urgent") != -1 {
		t.Error("SeverityRank")
	}
	r := scanFixtures(t)
	if !r.AtOrAbove("critical") || r.AtOrAbove("urgent") {
		t.Error("AtOrAbove")
	}
	if (Report{}).AtOrAbove("info") {
		t.Error("empty report")
	}
}

func TestRuleCatalogue(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, ru := range Rules() {
		if seen[ru.ID] {
			t.Errorf("duplicate rule %s", ru.ID)
		}
		seen[ru.ID] = true
		if SeverityRank(ru.Severity) < 0 || ru.Title == "" || ru.Description == "" {
			t.Errorf("rule %s incomplete", ru.ID)
		}
		if ru.ID != RulePrivateKey && len(ru.Sources) == 0 {
			t.Errorf("rule %s has no source", ru.ID)
		}
	}
	// Every finding on the fixtures must validate against the shared type.
	for _, f := range scanFixtures(t).Results {
		if err := f.Finding.Validate(); err != nil {
			t.Errorf("%s %s: %v", f.File, f.RuleID, err)
		}
	}
}

func FuzzScan(f *testing.F) {
	entries, _ := os.ReadDir(fixtures)
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(fixtures, e.Name())); err == nil && !e.IsDir() {
			f.Add(b)
		}
	}
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("ssh-rsa AAAAB3NzaC1yc2E= x"))
	f.Fuzz(func(t *testing.T, data []byte) {
		var r Report
		r.scanPEM(data, "f.pem", true)
		r.scanBare(data, "f.der", ".der")
		r.scanBare(data, "f.pub", ".pub")
		r.finish()
		_ = Text(r)
		if _, err := SARIF(r); err != nil {
			t.Fatal(err)
		}
	})
}

// The CBOM writer reads these identity fields; none of them is key material.
func TestCertificateIdentityFields(t *testing.T) {
	t.Parallel()
	r := scanFixtures(t)
	root := find(t, r, "p256-root-ca.pem")
	if root.SigAlgOID != "1.2.840.10045.4.3.2" {
		t.Errorf("SigAlgOID = %q, want ecdsa-with-SHA256", root.SigAlgOID)
	}
	if len(root.Fingerprint) != 64 || strings.ToLower(root.Fingerprint) != root.Fingerprint {
		t.Errorf("Fingerprint = %q, want 64 lower-case hex digits", root.Fingerprint)
	}
	if root.Serial == "" {
		t.Error("Serial is empty")
	}
	if root.BasicConstraints != "CA:TRUE" {
		t.Errorf("BasicConstraints = %q", root.BasicConstraints)
	}
	if got := find(t, r, "p256-leaf.pem").BasicConstraints; got != "CA:FALSE" {
		t.Errorf("leaf BasicConstraints = %q", got)
	}
	if got := root.KeyLabel(); got != "ECDSA P-256" {
		t.Errorf("KeyLabel = %q", got)
	}
}
