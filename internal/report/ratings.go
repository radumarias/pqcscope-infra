// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/scan"
)

// RatingsText renders the I2 group-list and stack ratings. Ratings are not
// findings and do not count toward the summary line or --fail-on.
func RatingsText(rs []scan.Rating) []byte {
	if len(rs) == 0 {
		return nil
	}
	scan.SortRatings(rs)
	counts := map[string]int{}
	for _, r := range rs {
		counts[r.Rating]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Group-list and stack ratings: %d pq-on, %d pq-available, %d classical-only\n",
		counts[scan.PQOn], counts[scan.PQAvailable], counts[scan.ClassicalOnly])
	for _, r := range rs {
		loc := r.File
		if r.Line > 0 {
			loc = fmt.Sprintf("%s:%d", r.File, r.Line)
		}
		val := r.Value
		if val != "" {
			val = " " + val
		}
		ref := ""
		if r.RuleID != "" {
			ref = " [" + r.RuleID + "]"
		}
		fmt.Fprintf(&b, "  %-14s %s %s%s%s\n", r.Rating, loc, r.Setting, val, ref)
	}
	return []byte(b.String())
}
