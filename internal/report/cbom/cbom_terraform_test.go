// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/certscan"
	"github.com/radumarias/pqcscope-infra/internal/tfscan"
)

// TestTerraformFindingsValidate renders Terraform findings, which the scan
// command passes in with the config findings, and checks them against the
// CycloneDX 1.7 schema.
func TestTerraformFindingsValidate(t *testing.T) {
	rep, err := tfscan.Scan(testdata + "/terraform")
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) == 0 {
		t.Fatal("test setup: no Terraform findings")
	}
	b, err := Render(fixedMeta, rep.Results, certscan.Report{})
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(t, b); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range parse(t, b).Components {
		for _, p := range c.Properties {
			if p.Name == "pqcscope:rule" && p.Value == tfscan.RuleACMKeyWeakRSA {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("no component for %s", tfscan.RuleACMKeyWeakRSA)
	}
}
