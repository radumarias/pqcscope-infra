// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package ansible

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
		{"ansible/group_vars/all.yml", []string{"2 ansible-tls-groups-classical-only X25519", "7 ansible-ssh-kex-classical-only X25519"}},
		{"ansible/roles/web/tasks/main.yml", []string{"6 openssh-kex-algorithms-classical-only X25519", "13 apache-sslprotocol-no-tls13 ECDHE"}},
		{"ansible/site.yml", nil},
	} {
		src, err := os.ReadFile("../../../testdata/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		src = []byte(strings.ReplaceAll(string(src), "\r\n", "\n"))
		check(t, c.file, Analyze(c.file, src), c.want)
	}
}

func TestLikely(t *testing.T) {
	if !Likely("roles/x/tasks/main.yml", nil) || !Likely("deploy.yml", []byte("- hosts: all\n")) || Likely("k8s/deploy.yaml", []byte("kind: Deployment\n")) {
		t.Error("Likely misclassified")
	}
}
