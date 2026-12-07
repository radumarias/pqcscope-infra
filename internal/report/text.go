// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package report renders scan results as text and SARIF.
package report

import (
	"fmt"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/scan"
)

// Text renders a plain-text report: one block per finding in file and line
// order, then a summary line.
func Text(rs []result.Result, stats scan.Stats) []byte {
	var b strings.Builder
	for _, r := range rs {
		loc := r.File
		if r.Line > 0 {
			loc = fmt.Sprintf("%s:%d", r.File, r.Line)
		}
		fmt.Fprintf(&b, "%s: %s [%s] %s\n", loc, strings.ToUpper(r.Severity), r.RuleID, r.Message)
		if r.Recommendation != "" {
			fmt.Fprintf(&b, "    fix: %s\n", r.Recommendation)
		}
	}
	counts := map[string]int{}
	for _, r := range rs {
		counts[r.Severity]++
	}
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", s, counts[s]))
		}
	}
	summary := fmt.Sprintf("%d findings", len(rs))
	if len(parts) > 0 {
		summary += " (" + strings.Join(parts, ", ") + ")"
	}
	fmt.Fprintf(&b, "%s; %d files analyzed\n", summary, stats.FilesAnalyzed)
	if skipped := stats.TooLarge + stats.Binary + stats.Unreadable + stats.TooDeep; skipped > 0 || stats.Truncated {
		fmt.Fprintf(&b, "skipped: %d too large, %d binary, %d unreadable, %d too deep", stats.TooLarge, stats.Binary, stats.Unreadable, stats.TooDeep)
		if stats.Truncated {
			fmt.Fprintf(&b, "; walk stopped at %d files", scan.MaxFiles)
		}
		b.WriteString("\n")
	}
	return []byte(b.String())
}
