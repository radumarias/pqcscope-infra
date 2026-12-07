// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package result

import "testing"

func TestSeverityRank(t *testing.T) {
	t.Parallel()
	for i, s := range []string{"info", "low", "medium", "high", "critical"} {
		if got := SeverityRank(s); got != i {
			t.Errorf("SeverityRank(%q) = %d, want %d", s, got, i)
		}
	}
	if SeverityRank(" HIGH ") != 3 || SeverityRank("") != -1 || SeverityRank("x") != -1 {
		t.Error("normalisation or unknown handling wrong")
	}
}

func TestSort(t *testing.T) {
	t.Parallel()
	mk := func(file string, line, col int, rule string) Result {
		var r Result
		r.File, r.Line, r.Column, r.RuleID = file, line, col, rule
		return r
	}
	rs := []Result{mk("b", 1, 1, "x"), mk("a", 2, 1, "x"), mk("a", 1, 2, "x"), mk("a", 1, 1, "z"), mk("a", 1, 1, "y")}
	Sort(rs)
	want := []string{"a:1:1:y", "a:1:1:z", "a:1:2:x", "a:2:1:x", "b:1:1:x"}
	for i, r := range rs {
		got := r.File + ":" + string(rune('0'+r.Line)) + ":" + string(rune('0'+r.Column)) + ":" + r.RuleID
		if got != want[i] {
			t.Errorf("position %d = %s, want %s", i, got, want[i])
		}
	}
}
