// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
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

func TestScanStubZeroFindings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := NewRoot()
	buf := new(bytes.Buffer)
	cmd.SetOut(buf)
	cmd.SetErr(buf)
	cmd.SetArgs([]string{"scan", dir, "--format", "text"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "not implemented yet") {
		t.Fatalf("missing stub message:\n%s", out)
	}
	if !strings.Contains(out, "0 findings") {
		t.Fatalf("missing zero-findings line:\n%s", out)
	}
}

func TestScanWritesOutputFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.txt")
	cmd := NewRoot()
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{"scan", dir, "--format", "cbom", "--output", outPath})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "not implemented yet") {
		t.Fatalf("output file: %q", body)
	}
}

func TestScanUnknownFormat(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cmd := NewRoot()
	cmd.SetOut(new(bytes.Buffer))
	cmd.SetErr(new(bytes.Buffer))
	cmd.SetArgs([]string{"scan", dir, "--format", "xml"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for unknown format")
	}
}
