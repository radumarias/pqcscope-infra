// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const tfFixtures = fixtures + "/terraform"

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

func TestScanTerraformText(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", tfFixtures+"/lb")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"listeners.tf:5: HIGH [aws-lb-listener-ssl-policy-unset]",
		"listeners.tf:50: INFO [aws-lb-listener-ssl-policy-pq]",
		"Terraform files scanned: 2",
		"Not assessed:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestScanTerraformFailOn(t *testing.T) {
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

func TestScanTerraformSARIF(t *testing.T) {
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
	// The Terraform rule must be in the rule table, not only in the results.
	if !strings.Contains(string(body), `"id": "aws-acm-certificate-key-rsa-below-2048"`) {
		t.Fatalf("rule missing from the SARIF rule table: %.300s", body)
	}
}

func TestScanTerraformCBOM(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", tfFixtures+"/acm", "--format", "cbom")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"specVersion": "1.7"`) || !strings.Contains(out, "aws-acm-certificate-key-quantum-vulnerable") {
		t.Fatalf("CBOM lacks the Terraform findings: %.400s", out)
	}
}
