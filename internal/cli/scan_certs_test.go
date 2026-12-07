// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const certFixtures = "../../testdata/certs"

func runScan(t *testing.T, args ...string) string {
	t.Helper()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs(append([]string{"scan"}, args...))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestScanCertificatesText(t *testing.T) {
	t.Parallel()
	out := runScan(t, certFixtures, "--format", "text")
	for _, want := range []string{
		"[critical] p256-root-ca.pem:1 cert-ecdsa-p256-ca",
		"Chrome stops trusting CA keys using ECDSA P-256 from 2027-03-15",
		"[high] p256-private.key:1 key-private-committed",
		"(key bytes not shown)",
		"not assessed:",
		"32 findings",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q", want)
		}
	}
	golden, err := os.ReadFile("../../testdata/golden/certs.txt")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(out, "\r\n", "\n") != strings.ReplaceAll(string(golden), "\r\n", "\n") {
		t.Error("CLI text output differs from testdata/golden/certs.txt")
	}
}

func TestScanCertificatesSARIF(t *testing.T) {
	t.Parallel()
	out := runScan(t, certFixtures, "--format", "sarif")
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) != 32 {
		t.Fatalf("SARIF: version %q, %d runs", log.Version, len(log.Runs))
	}
}

func TestScanCertificatesToFile(t *testing.T) {
	t.Parallel()
	outPath := filepath.Join(t.TempDir(), "out", "report.sarif.json")
	runScan(t, certFixtures, "--format", "sarif", "--output", outPath)
	body, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(body), `"cert-ecdsa-p256-ca"`) {
		t.Fatalf("output file: %v %q", err, body)
	}
}

func TestScanCBOMNotImplemented(t *testing.T) {
	t.Parallel()
	out := runScan(t, certFixtures, "--format", "cbom")
	if !strings.Contains(out, "not implemented yet") {
		t.Fatalf("cbom output: %q", out)
	}
}

func TestScanMissingPath(t *testing.T) {
	t.Parallel()
	cmd := NewRoot()
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{"scan", filepath.Join(t.TempDir(), "nope")})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected an error for a missing path")
	}
}
