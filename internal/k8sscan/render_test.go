// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"os/exec"
	"strings"
	"testing"
)

func TestHelmRenderFallback(t *testing.T) {
	rep, err := ScanWith(fixtures+"/helm/rendered", Options{Render: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 0 || !strings.Contains(notAssessed(rep), "templates/ca.yaml:10 Certificate <template>-ca: private key algorithm \"<template>\" is not a literal") {
		t.Fatalf("without helm: %v\n%s", got(rep), notAssessed(rep))
	}
}

func TestHelmTemplate(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not on PATH")
	}
	rep, err := ScanWith(fixtures+"/helm", Options{Render: true})
	if err != nil {
		t.Fatal(err)
	}
	// helm evaluates the pipeline and the release name, so the CA is found and
	// its selfSigned issuer makes it a root. Rendered findings carry no line.
	var found bool
	for _, r := range rep.Results {
		if r.File == "rendered/templates/ca.yaml" && r.RuleID == RuleCertManagerP256CA && r.Severity == "critical" && r.Line == 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no critical P-256 CA from the rendered chart: %v\n%s", got(rep), notAssessed(rep))
	}
	// The demo chart does not render (it references a missing value), so it
	// falls back to the built-in values filling and says so.
	na := notAssessed(rep)
	if !strings.Contains(na, "demo/Chart.yaml:0 helm template failed") {
		t.Fatalf("missing the fallback note:\n%s", na)
	}
	for _, r := range rep.Results {
		if r.File == "demo/templates/certificate.yaml" && r.Line == 10 {
			return
		}
	}
	t.Fatalf("demo chart was not read with the fallback: %v", got(rep))
}
