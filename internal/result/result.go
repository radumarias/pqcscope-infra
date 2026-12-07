// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package result holds the scan result type shared by the detectors and the
// report writers.
//
// pqcscope-common's finding.Finding has no rule identifier, and the SARIF
// writer needs one. Until the common module grows a RuleID field (tracked as a
// follow-up), Result wraps a finding.Finding and adds it locally.
package result

import (
	"sort"
	"strings"

	"github.com/radumarias/pqcscope-common/finding"
)

// Result is one detection: the shared finding plus the id of the rule that
// raised it.
type Result struct {
	finding.Finding
	RuleID string
}

// Severities in ascending order.
var severityOrder = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank returns the rank of a severity name (info=0 … critical=4), or
// -1 if the name is not a known severity.
func SeverityRank(s string) int {
	s = strings.ToLower(strings.TrimSpace(s))
	for i, name := range severityOrder {
		if name == s {
			return i
		}
	}
	return -1
}

// Sort orders results by file, line, column, then rule id so that output is
// stable across runs and platforms.
func Sort(rs []Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
}

// AtOrAbove reports whether any result has a severity at or above min.
func AtOrAbove(rs []Result, min string) bool {
	want := SeverityRank(min)
	if want < 0 {
		return false
	}
	for _, r := range rs {
		if SeverityRank(r.Severity) >= want {
			return true
		}
	}
	return false
}
