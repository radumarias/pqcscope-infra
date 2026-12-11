// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const certFixtures = "../../testdata/certs"

func TestScanCertificatesText(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", certFixtures, "--format", "text")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"p256-root-ca.pem:1: CRITICAL [cert-ecdsa-p256-ca]",
		"Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15",
		"p256-private.key:1: HIGH [key-private-committed]",
		"certificate and key inventory",
		"(key bytes not shown)",
		"not assessed:",
		"37 findings (critical: 2, high: 13, medium: 12, low: 5, info: 5)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q", want)
		}
	}
}

// The config detectors and the certificate detector run in one scan.
func TestScanRunsConfigAndCertificateDetectorsTogether(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	copyFile(t, "../../testdata/nginx/positive.conf", filepath.Join(dir, "etc", "nginx", "nginx.conf"))
	copyFile(t, certFixtures+"/p256-root-ca.pem", filepath.Join(dir, "pki", "root.crt"))
	copyFile(t, certFixtures+"/p256-leaf.pem", filepath.Join(dir, "pki", "leaf.crt"))
	out, err := run(t, "scan", dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[nginx-ssl-ecdh-curve-classical-only]", "pki/root.crt:1: CRITICAL [cert-ecdsa-p256-ca]", "pki/leaf.crt:1: MEDIUM [cert-quantum-vulnerable-leaf]"} {
		if !strings.Contains(out, want) {
			t.Errorf("combined output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "pki/leaf.crt:1: CRITICAL") || strings.Contains(out, "pki/leaf.crt:1: HIGH [cert-ecdsa-p256-ca]") {
		t.Errorf("a P-256 leaf must not raise the P-256 CA rule:\n%s", out)
	}
	// One severity gate covers both detectors: a critical certificate finding
	// fails the run even though the nginx findings are only high.
	_, err = run(t, "scan", dir, "--fail-on", "critical")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 {
		t.Fatalf("--fail-on critical: want exit 2 from the P-256 root, got %v", err)
	}
}

func TestScanCertificatesSARIF(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", certFixtures, "--format", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				RuleIndex           int               `json:"ruleIndex"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]any    `json:"properties"`
			} `json:"results"`
			Invocations []struct {
				Notifications []struct {
					Message struct {
						Text string `json:"text"`
					} `json:"message"`
				} `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 37 {
		t.Fatalf("SARIF: version %q, %d runs", log.Version, len(log.Runs))
	}
	run0 := log.Runs[0]
	ids := map[string]bool{}
	for _, r := range run0.Tool.Driver.Rules {
		ids[r.ID] = true
	}
	for _, id := range []string{"cert-ecdsa-p256-ca", "nginx-ssl-ecdh-curve-classical-only", "openssh-kex-algorithms-hybrid-removed"} {
		if !ids[id] {
			t.Errorf("rule table lacks %s", id)
		}
	}
	var p256 int
	for _, r := range run0.Results {
		if run0.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
		}
		if len(r.PartialFingerprints["pqcscopeInfra/v1"]) != 32 {
			t.Errorf("%s: fingerprint %v", r.RuleID, r.PartialFingerprints)
		}
		if r.RuleID == "cert-ecdsa-p256-ca" {
			p256++
			if r.Properties["oid"] != "1.2.840.10045.3.1.7" {
				t.Errorf("P-256 CA result OID = %v", r.Properties["oid"])
			}
		}
	}
	if p256 != 3 {
		t.Errorf("P-256 CA results = %d, want 3 (root, v1 root, intermediate)", p256)
	}
	if len(run0.Invocations) != 1 || len(run0.Invocations[0].Notifications) == 0 {
		t.Error("not-assessed material is missing from toolExecutionNotifications")
	}
}

func TestScanCertificatesToFile(t *testing.T) {
	t.Parallel()
	outPath := filepath.Join(t.TempDir(), "out", "report.sarif.json")
	if _, err := run(t, "scan", certFixtures, "--format", "sarif", "--output", outPath); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(body), `"cert-ecdsa-p256-ca"`) {
		t.Fatalf("output file: %v %q", err, body)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// A tree with only certificates must not say "0 files analyzed" next to real
// findings: the summary counts the certificate and key files it read.
func TestScanCertificateOnlySummary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	copyFile(t, certFixtures+"/p256-root-ca.pem", filepath.Join(dir, "pki", "root.crt"))
	copyFile(t, certFixtures+"/p256-leaf.pem", filepath.Join(dir, "pki", "leaf.crt"))
	out, err := run(t, "scan", dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "0 config files and 2 certificate/key files analyzed") {
		t.Errorf("summary does not count the certificate files:\n%s", out)
	}
	if strings.Contains(out, "0 files analyzed") {
		t.Errorf("summary still claims 0 files analyzed:\n%s", out)
	}
}

// A tree with no config and no certificates keeps the plain wording.
func TestScanEmptyTreeSummary(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if out != "0 findings; 0 files analyzed\n" {
		t.Errorf("%q", out)
	}
}

// A config-only tree keeps the original wording.
func TestScanConfigOnlySummary(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	copyFile(t, "../../testdata/nginx/positive.conf", filepath.Join(dir, "etc", "nginx", "nginx.conf"))
	out, err := run(t, "scan", dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "; 1 files analyzed\n") || strings.Contains(out, "certificate/key files") {
		t.Errorf("%s", out)
	}
}

func TestScanCBOM(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	copyFile(t, "../../testdata/nginx/positive.conf", filepath.Join(dir, "etc", "nginx", "nginx.conf"))
	copyFile(t, certFixtures+"/p256-root-ca.pem", filepath.Join(dir, "pki", "root.crt"))
	out, err := run(t, "scan", dir, "--format", "cbom")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.7" {
		t.Errorf("header: %+v", doc)
	}
	var certs, algs int
	for _, c := range doc.Components {
		switch c.CryptoProperties.AssetType {
		case "certificate":
			certs++
		case "algorithm":
			algs++
		}
	}
	if certs != 1 || algs < 3 {
		t.Errorf("%d certificate and %d algorithm components", certs, algs)
	}
	if strings.Contains(out, "not implemented") {
		t.Error("cbom still reports not implemented")
	}
	// The severity gate applies to the CBOM format too, and the report is
	// still written first.
	outPath := filepath.Join(t.TempDir(), "out", "cbom.json")
	_, err = run(t, "scan", dir, "--format", "cbom", "--output", outPath, "--fail-on", "critical")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 {
		t.Fatalf("want exit 2, got %v", err)
	}
	if _, statErr := os.Stat(outPath); statErr != nil {
		t.Fatalf("CBOM not written before failing: %v", statErr)
	}
}
