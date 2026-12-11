// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/certscan"
	"github.com/radumarias/pqcscope-infra/internal/k8sscan"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/tfscan"
)

// TestEveryRuleDocumented requires every rule id to appear in docs/*.md, so
// a rule cannot ship without its page.
func TestEveryRuleDocumented(t *testing.T) {
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("docs not found: %v", err)
	}
	var all strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(b)
	}
	docs := all.String()
	var ids []string
	for _, r := range rules.All() {
		ids = append(ids, r.ID)
	}
	for _, r := range certscan.Rules() {
		ids = append(ids, r.ID)
	}
	for _, r := range tfscan.Rules() {
		ids = append(ids, r.ID)
	}
	for _, r := range k8sscan.Rules() {
		ids = append(ids, r.ID)
	}
	for _, id := range ids {
		if !strings.Contains(docs, id) {
			t.Errorf("rule %s is not documented in docs/*.md", id)
		}
	}
}
