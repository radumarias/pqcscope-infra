// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package haproxy

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

// findingsOnly drops the I2 rating pseudo-results.
func findingsOnly(rs []result.Result) []result.Result {
	var out []result.Result
	for _, r := range rs {
		if !strings.HasPrefix(r.RuleID, "rating-") {
			out = append(out, r)
		}
	}
	return out
}

func summary(rs []result.Result) []string {
	var out []string
	for _, r := range rs {
		out = append(out, fmt.Sprintf("%d %s %s", r.Line, r.RuleID, r.Algorithm))
	}
	return out
}

func check(t *testing.T, name string, rs []result.Result, want []string) {
	t.Helper()
	rs = findingsOnly(rs)
	result.Sort(rs)
	got := summary(rs)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s:\ngot  %q\nwant %q", name, got, want)
	}
	for _, r := range rs {
		if err := r.Finding.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !strings.Contains(r.Recommendation, "https://") {
			t.Errorf("%s: recommendation lacks a source", name)
		}
		if strings.Contains(strings.ToLower(r.Message), "classically broken") {
			t.Errorf("%s: wording", name)
		}
	}
}

func TestFixtures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file string
		want []string
	}{
		{"haproxy/haproxy.cfg", []string{"4 haproxy-curves-classical-only X25519", "7 haproxy-ssl-max-ver-below-tls13 ECDHE", "11 haproxy-curves-classical-only P-384", "13 haproxy-ssl-max-ver-below-tls13 ECDHE"}},
		{"haproxy/negative.cfg", nil},
	} {
		src, err := os.ReadFile("../../../testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		src = []byte(strings.ReplaceAll(string(src), "\r\n", "\n"))
		check(t, c.file, Analyze(c.file, src), c.want)
	}
}

func TestRemoved(t *testing.T) {
	rs := Analyze("h.cfg", []byte("global\n  ssl-default-bind-curves DEFAULT:-X25519MLKEM768\n"))
	check(t, "removed", rs, []string{"2 haproxy-curves-hybrid-removed X25519MLKEM768"})
}
