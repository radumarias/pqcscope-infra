// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"testing"
)

func TestRatings(t *testing.T) {
	rs, stats, err := Scan(testdata)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range stats.Ratings {
		got[fmt.Sprintf("%s:%d", r.File, r.Line)] = r.Rating
	}
	for loc, want := range map[string]string{
		"nginx/negative.conf:4":                        PQOn,
		"ssh/etc/ssh/sshd_config.d/10-negative.conf:3": PQOn,
		"stack/new-go/go.mod:3":                        PQAvailable,
		"stack/Dockerfile:8":                           PQAvailable,
	} {
		if got[loc] != want {
			t.Errorf("%s rated %q, want %q", loc, got[loc], want)
		}
	}
	for _, r := range rs {
		if r.RuleID == "rating-pq-on" || r.RuleID == "rating-pq-available" {
			t.Fatalf("rating leaked into findings: %+v", r)
		}
	}
	classical := RatingsFrom(rs)
	if len(classical) == 0 || classical[0].Rating != ClassicalOnly {
		t.Fatalf("no classical-only ratings derived")
	}
	if got := Analyze("stack/Dockerfile", []byte("FROM alpine:3.22\n")); len(got) != 0 {
		t.Fatalf("Analyze returned ratings as findings: %+v", got)
	}
}
