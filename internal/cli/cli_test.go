// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtures = "../../testdata"

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return buf.String(), err
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	out, err := run(t, "version")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "pqcscope-infra ") {
		t.Fatalf("version output: %q", out)
	}
}

func TestScanEmptyDirectory(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", t.TempDir(), "--format", "text")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "0 findings") {
		t.Fatalf("output:\n%s", out)
	}
	if strings.Contains(out, "not implemented") {
		t.Fatalf("stub message still present:\n%s", out)
	}
}

func TestScanFixturesText(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", fixtures)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"nginx/positive.conf:5: HIGH [nginx-ssl-ecdh-curve-classical-only]",
		"ssh/etc/ssh/sshd_config:4: HIGH [openssh-kex-algorithms-classical-only]",
		// The fixture tree also holds committed certificates and keys, which
		// the same scan reports (see scan_certs_test.go).
		"51 findings (critical: 2, high: 32, medium: 10, low: 4, info: 3); 8 config files and 28 certificate/key files analyzed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestScanSARIFToFile(t *testing.T) {
	t.Parallel()
	outPath := filepath.Join(t.TempDir(), "sub", "report.sarif")
	stdout, err := run(t, "scan", fixtures, "--format", "sarif", "--output", outPath)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "" {
		t.Fatalf("stdout should be empty with --output, got %q", stdout)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("not SARIF 2.1.0: %v", doc["version"])
	}
}

func TestScanFailOn(t *testing.T) {
	t.Parallel()
	_, err := run(t, "scan", fixtures, "--fail-on", "high")
	var ee *ExitError
	if !errors.As(err, &ee) || ee.Code != 2 {
		t.Fatalf("want ExitError code 2, got %v", err)
	}
	// The config fixtures alone top out at high; the certificate fixtures add
	// critical findings (self-signed P-256 roots).
	if _, err := run(t, "scan", fixtures+"/nginx", "--fail-on", "critical"); err != nil {
		t.Fatalf("critical gate should pass on the nginx fixtures: %v", err)
	}
	if _, err := run(t, "scan", fixtures, "--fail-on", "critical"); err == nil {
		t.Fatal("critical gate should fail: the fixtures hold a self-signed P-256 root CA")
	}
	if _, err := run(t, "scan", t.TempDir(), "--fail-on", "info"); err != nil {
		t.Fatalf("no findings should pass: %v", err)
	}
	if _, err := run(t, "scan", fixtures, "--fail-on", "urgent"); err == nil || errors.As(err, &ee) && ee.Code == 2 {
		t.Fatalf("bad --fail-on should be a usage error, got %v", err)
	}
}

func TestScanFailOnStillWritesReport(t *testing.T) {
	t.Parallel()
	outPath := filepath.Join(t.TempDir(), "r.sarif")
	_, err := run(t, "scan", fixtures, "--format", "sarif", "--output", outPath, "--fail-on", "high")
	if err == nil {
		t.Fatal("expected gate failure")
	}
	if _, statErr := os.Stat(outPath); statErr != nil {
		t.Fatalf("report not written before failing: %v", statErr)
	}
}

func TestScanUnknownAndUnimplementedFormats(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := run(t, "scan", dir, "--format", "xml"); err == nil {
		t.Fatal("expected error for unknown format")
	}
	_, err := run(t, "scan", dir, "--format", "cbom")
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("cbom should report not implemented, got %v", err)
	}
}

func TestScanMissingPath(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "scan", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error")
	}
}
