// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package sshd

import (
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/oid"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/rules"
)

func TestAnalyzeFields(t *testing.T) {
	t.Parallel()
	src := "Port 22\r\n  KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\r\n"
	rs := Analyze("etc/ssh/sshd_config", []byte(src))
	if len(rs) != 1 {
		t.Fatalf("got %d results, want 1", len(rs))
	}
	r := rs[0]
	if r.RuleID != rules.SSHClassicalOnly || r.Line != 2 || r.Column != 3 {
		t.Errorf("rule/location = %s %d:%d", r.RuleID, r.Line, r.Column)
	}
	if r.Algorithm != "X25519" || r.OID != oid.X25519 {
		t.Errorf("algorithm/OID = %q/%q", r.Algorithm, r.OID)
	}
	if r.API != "KexAlgorithms" || r.Verdict != verdict.Broken || r.Category != category.HybridDisabled || r.Severity != "high" {
		t.Errorf("fields = %+v", r.Finding)
	}
	if err := r.Finding.Validate(); err != nil {
		t.Error(err)
	}
	if !strings.Contains(r.Message, "classically secure but quantum-vulnerable") || strings.Contains(r.Message, "classically broken") {
		t.Errorf("message framing: %s", r.Message)
	}
	if !strings.Contains(r.Recommendation, "release-10.0") || !strings.Contains(r.Recommendation, "release-9.9") {
		t.Errorf("recommendation lacks sources: %s", r.Recommendation)
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		list string
		rule string
		algo string
	}{
		{"curve25519-sha256", rules.SSHClassicalOnly, "X25519"},
		{"curve25519-sha256@libssh.org", rules.SSHClassicalOnly, "X25519"},
		{"ecdh-sha2-nistp256,curve25519-sha256", rules.SSHClassicalOnly, "P-256"},
		{"ecdh-sha2-nistp521", rules.SSHClassicalOnly, "P-521"},
		{"diffie-hellman-group14-sha256", rules.SSHClassicalOnly, "diffie-hellman-group14-sha256"},
		{"ecdh-sha2-*", rules.SSHClassicalOnly, "P-256"},
		{"CURVE25519-SHA256", rules.SSHClassicalOnly, "X25519"},
		{"-mlkem768x25519-sha256", rules.SSHHybridRemoved, "mlkem768x25519-sha256"},
		{"-sntrup761x25519-sha512@openssh.com", rules.SSHHybridRemoved, "sntrup761x25519-sha512@openssh.com"},
		{"-curve25519-sha256,mlkem768x25519-sha256", rules.SSHHybridRemoved, "mlkem768x25519-sha256"},
		{"-*", rules.SSHHybridRemoved, "*"},
		{"-mlkem*", rules.SSHHybridRemoved, "mlkem*"},
		// silent
		{"+curve25519-sha256", "", ""},
		{"^curve25519-sha256", "", ""},
		{"+mlkem768x25519-sha256", "", ""},
		{"mlkem768x25519-sha256", "", ""},
		{"sntrup761x25519-sha512", "", ""},
		{"sntrup761x25519-sha512@openssh.com,curve25519-sha256", "", ""},
		{"curve25519-sha256,mlkem768x25519-sha256", "", ""},
		{"mlkem*", "", ""},
		{"*", "", ""},
		{"-curve25519-sha256", "", ""},
		{"-diffie-hellman-*", "", ""},
		{"future-kex", "", ""},
		{"curve25519-sha256,future-kex", "", ""},
		{"", "", ""},
		{",,", "", ""},
		{"[", "", ""},
	}
	for _, tc := range cases {
		rule, algo, _ := classify(tc.list)
		if rule != tc.rule || (rule != "" && algo != tc.algo) {
			t.Errorf("classify(%q) = %q,%q want %q,%q", tc.list, rule, algo, tc.rule, tc.algo)
		}
	}
}

func TestParsing(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
		want int
	}{
		{"equals separator", "KexAlgorithms=curve25519-sha256\n", 1},
		{"equals with spaces", "KexAlgorithms = curve25519-sha256\n", 1},
		{"lower-case keyword", "kexalgorithms curve25519-sha256\n", 1},
		{"quoted", "KexAlgorithms \"curve25519-sha256\"\n", 1},
		{"unterminated quote", "KexAlgorithms \"curve25519-sha256\n", 0},
		{"trailing words ignored", "KexAlgorithms curve25519-sha256 # note\n", 1},
		{"comment", "# KexAlgorithms curve25519-sha256\n", 0},
		{"indented comment", "   # KexAlgorithms curve25519-sha256\n", 0},
		{"prefix of another keyword", "KexAlgorithmsX curve25519-sha256\n", 0},
		{"no value", "KexAlgorithms\n", 0},
		{"template", "KexAlgorithms {{ kex }}\n", 0},
		{"shell variable", "KexAlgorithms $KEX\n", 0},
		{"two directives", "KexAlgorithms curve25519-sha256\nMatch all\nKexAlgorithms ecdh-sha2-nistp256\n", 2},
	}
	for _, tc := range cases {
		if got := len(Analyze("sshd_config", []byte(tc.src))); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestHostileInput(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	inputs := map[string]string{
		"long line":    "KexAlgorithms " + strings.Repeat("curve25519-sha256,", mib/18),
		"no newlines":  strings.Repeat("KexAlgorithms ", mib/14),
		"many commas":  "KexAlgorithms " + strings.Repeat(",", mib),
		"wildcards":    "KexAlgorithms " + strings.Repeat("*", mib),
		"nul":          strings.Repeat("\x00", mib),
		"many newline": strings.Repeat("\n", mib),
	}
	for name, in := range inputs {
		rs := Analyze("sshd_config", []byte(in))
		if name == "long line" && len(rs) != 1 {
			t.Errorf("%s: got %d results", name, len(rs))
		}
		if name != "long line" && len(rs) > 1 {
			t.Errorf("%s: got %d results", name, len(rs))
		}
	}
}
