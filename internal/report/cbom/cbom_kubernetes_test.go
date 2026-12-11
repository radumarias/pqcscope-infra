// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/certscan"
	"github.com/radumarias/pqcscope-infra/internal/k8sscan"
)

// TestKubernetesFindingsValidate renders Kubernetes, Helm and cert-manager
// findings, which the scan command passes in with the config findings, and
// checks them against the CycloneDX 1.7 schema.
func TestKubernetesFindingsValidate(t *testing.T) {
	rep, err := k8sscan.Scan(testdata)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) == 0 {
		t.Fatal("test setup: no Kubernetes findings")
	}
	b, err := Render(fixedMeta, rep.Results, certscan.Report{})
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(t, b); err != nil {
		t.Fatal(err)
	}
}
