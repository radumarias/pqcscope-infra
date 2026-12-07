// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package nginx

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
	src := "http {\n  server {\n\tssl_ecdh_curve X25519:prime256v1;\n  }\n}\n"
	rs := Analyze("conf/site.conf", []byte(src))
	if len(rs) != 1 {
		t.Fatalf("got %d results, want 1", len(rs))
	}
	r := rs[0]
	if r.RuleID != rules.NginxClassicalOnly {
		t.Errorf("rule = %q", r.RuleID)
	}
	if r.File != "conf/site.conf" || r.Line != 3 || r.Column != 2 {
		t.Errorf("location = %s:%d:%d, want conf/site.conf:3:2", r.File, r.Line, r.Column)
	}
	if r.Algorithm != "X25519" || r.OID != oid.X25519 {
		t.Errorf("algorithm/OID = %q/%q", r.Algorithm, r.OID)
	}
	if r.API != "ssl_ecdh_curve" || r.Primitive != "key-agree" {
		t.Errorf("api/primitive = %q/%q", r.API, r.Primitive)
	}
	if r.Verdict != verdict.Broken || r.Category != category.HybridDisabled {
		t.Errorf("verdict/category = %q/%q", r.Verdict, r.Category)
	}
	if r.Severity != "high" || r.Priority != "hndl" {
		t.Errorf("severity/priority = %q/%q", r.Severity, r.Priority)
	}
	if err := r.Finding.Validate(); err != nil {
		t.Errorf("finding does not validate: %v", err)
	}
	// Wording: quantum-vulnerable, never classically broken.
	if !strings.Contains(r.Message, "classically secure but quantum-vulnerable") {
		t.Errorf("message lacks the framing: %s", r.Message)
	}
	if strings.Contains(strings.ToLower(r.Message), "classically broken") {
		t.Errorf("message calls the group classically broken: %s", r.Message)
	}
	if !strings.Contains(r.Recommendation, "https://blog.nginx.org/blog/pqc-nginx") {
		t.Errorf("recommendation lacks its source: %s", r.Recommendation)
	}
}

func TestParserEdgeCases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  string
		want int
		line int
	}{
		{"comment after directive", "ssl_ecdh_curve prime256v1; # x\n", 1, 1},
		{"comment line", "# ssl_ecdh_curve prime256v1;\n", 0, 0},
		{"hash inside quoted string is not a comment", "ssl_ecdh_curve \"prime256v1#x\";\n", 0, 0}, // unknown group, silent
		{"directive after block open on same line", "server { ssl_ecdh_curve prime256v1; }\n", 1, 1},
		{"directive after close brace", "server {}\nssl_ecdh_curve prime256v1;\n", 1, 2},
		{"missing semicolon at EOF", "ssl_ecdh_curve prime256v1", 0, 0},
		{"block, not a statement", "ssl_ecdh_curve prime256v1 {\n}\n", 0, 0},
		{"two args", "ssl_ecdh_curve prime256v1 secp384r1;\n", 0, 0},
		{"no args", "ssl_ecdh_curve;\n", 0, 0},
		{"directive name inside a quoted string", "return 200 \"ssl_ecdh_curve prime256v1;\";\n", 0, 0},
		{"multi-line quoted value keeps line numbers", "set $x \"a\nb\";\nssl_ecdh_curve prime256v1;\n", 1, 3},
		{"unterminated quote", "ssl_ecdh_curve \"prime256v1;\nssl_ecdh_curve prime256v1;\n", 0, 0},
		{"variable braces at end of line", "ssl_ecdh_curve ${x\nssl_ecdh_curve prime256v1;\n", 0, 0},
		{"CRLF", "http {\r\nssl_ecdh_curve prime256v1;\r\n}\r\n", 1, 2},
		{"tabs", "\t\tssl_ecdh_curve\tprime256v1\t;\n", 1, 1},
		{"case-sensitive directive name", "SSL_ECDH_CURVE prime256v1;\n", 0, 0},
	}
	for _, tc := range cases {
		rs := Analyze("x.conf", []byte(tc.src))
		if len(rs) != tc.want {
			t.Errorf("%s: got %d results, want %d: %+v", tc.name, len(rs), tc.want, rs)
			continue
		}
		if tc.want == 1 && rs[0].Line != tc.line {
			t.Errorf("%s: line = %d, want %d", tc.name, rs[0].Line, tc.line)
		}
	}
}

func TestHostileInput(t *testing.T) {
	t.Parallel()
	const mib = 1 << 20
	inputs := map[string]string{
		"deep braces":      strings.Repeat("{", mib),
		"deep close":       strings.Repeat("}", mib),
		"one huge token":   "ssl_ecdh_curve " + strings.Repeat("a", mib) + ";",
		"many args":        "ssl_ecdh_curve" + strings.Repeat(" a", mib/2) + ";",
		"unterminated":     strings.Repeat("\"", mib),
		"dollar brace":     strings.Repeat("${", mib/2),
		"many statements":  strings.Repeat("a;", mib/2),
		"hash storm":       strings.Repeat("#", mib),
		"backslash quotes": "\"" + strings.Repeat("\\", mib),
		"nul bytes":        strings.Repeat("\x00", mib),
	}
	for name, in := range inputs {
		if rs := Analyze("x.conf", []byte(in)); len(rs) != 0 {
			t.Errorf("%s: unexpected results %d", name, len(rs))
		}
	}
}

func TestLikely(t *testing.T) {
	t.Parallel()
	if !Likely([]byte("  SSL_ECDH_CURVE x;")) || Likely([]byte("listen 80;")) {
		t.Fatal("Likely gate wrong")
	}
}
