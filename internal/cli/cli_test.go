// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	t.Parallel()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "pqcscope-infra ") {
		t.Fatalf("version output: %q", buf.String())
	}
}

const tfFixtures = "../../testdata/terraform"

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

func TestScanEmptyDirZeroFindings(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", t.TempDir(), "--format", "text", "--fail-on", "info")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "0 findings") || !strings.Contains(out, "Terraform files scanned: 0") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestScanTerraformText(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", tfFixtures+"/lb")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"listeners.tf:5: [high] aws-lb-listener-ssl-policy-unset",
		"listeners.tf:50: [info] aws-lb-listener-ssl-policy-pq",
		"Not assessed:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func exitCode(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	if err != nil {
		return 1
	}
	return 0
}

func TestFailOn(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path, failOn string
		want         int
	}{
		{tfFixtures + "/lb", "high", 2},
		{tfFixtures + "/lb", "critical", 0},
		{tfFixtures + "/tls", "critical", 2}, // the P-256 root CA
		{tfFixtures + "/acm", "high", 2},     // RSA_1024
		{tfFixtures + "/acm", "critical", 0},
		{tfFixtures + "/negative", "info", 0},
		{tfFixtures + "/lb", "", 0},
	}
	for _, c := range cases {
		args := []string{"scan", c.path}
		if c.failOn != "" {
			args = append(args, "--fail-on", c.failOn)
		}
		_, err := run(t, args...)
		if got := exitCode(err); got != c.want {
			t.Errorf("%v: exit %d, want %d (%v)", args, got, c.want, err)
		}
	}
}

func TestFailOnUnknownSeverity(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "scan", t.TempDir(), "--fail-on", "urgent"); err == nil {
		t.Fatal("expected an error for an unknown severity")
	}
}

func TestScanSARIFOutputFile(t *testing.T) {
	t.Parallel()
	outPath := filepath.Join(t.TempDir(), "out", "report.sarif")
	if _, err := run(t, "scan", tfFixtures+"/acm", "--format", "sarif", "--output", outPath); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"version": "2.1.0"`) || !strings.Contains(string(body), "aws-acm-certificate-key-rsa-below-2048") {
		t.Fatalf("output file: %.300s", body)
	}
}

func TestScanCBOMNotImplemented(t *testing.T) {
	t.Parallel()
	_, err := run(t, "scan", t.TempDir(), "--format", "cbom")
	if err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("err = %v", err)
	}
}

func TestScanUnknownFormat(t *testing.T) {
	t.Parallel()
	if _, err := run(t, "scan", t.TempDir(), "--format", "xml"); err == nil {
		t.Fatal("expected error for unknown format")
	}
}
