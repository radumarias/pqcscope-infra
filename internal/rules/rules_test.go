// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

func TestCatalogue(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, r := range All() {
		if seen[r.ID] {
			t.Errorf("duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if result.SeverityRank(r.Severity) < 0 {
			t.Errorf("%s: bad severity %q", r.ID, r.Severity)
		}
		if r.Title == "" || r.Description == "" || r.Surface == "" || r.Priority == "" {
			t.Errorf("%s: missing metadata", r.ID)
		}
		if len(r.Sources) == 0 {
			t.Errorf("%s: a rule needs at least one source", r.ID)
		}
		// Tone: quantum-vulnerable is not classically broken.
		if strings.Contains(strings.ToLower(r.Description), "classically broken") {
			t.Errorf("%s: description calls a group classically broken", r.ID)
		}
		if got, ok := ByID(r.ID); !ok || got.ID != r.ID {
			t.Errorf("ByID(%q) failed", r.ID)
		}
	}
	if _, ok := ByID("nope"); ok {
		t.Error("ByID found a rule that does not exist")
	}
	// All must hand out a copy.
	a := All()
	a[0].ID = "mutated"
	if All()[0].ID == "mutated" {
		t.Error("All exposes the internal slice")
	}
}
