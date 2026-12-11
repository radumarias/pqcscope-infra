// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tlsgroups

import (
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	t.Parallel()
	cases := []struct {
		list    string
		want    Outcome
		algo    string
		hasOID  bool
		draft   bool
		comment string
	}{
		// reported
		{"X25519:prime256v1:secp384r1", ClassicalOnly, "X25519", true, false, "NGINX blog example"},
		{"prime256v1", ClassicalOnly, "P-256", true, false, ""},
		{"secp256r1", ClassicalOnly, "P-256", true, false, ""},
		{"P-384", ClassicalOnly, "P-384", true, false, ""},
		{"secp521r1:secp384r1", ClassicalOnly, "P-521", true, false, "first classical group is blamed"},
		{"X448", ClassicalOnly, "X448", true, false, ""},
		{"ffdhe2048", ClassicalOnly, "ffdhe2048", false, false, "no OID in pqcscope-common"},
		{"X25519Kyber768Draft00:X25519", ClassicalOnly, "X25519", true, true, "draft Kyber is not a hybrid"},
		{"X25519Kyber768Draft00", ClassicalOnly, "X25519Kyber768Draft00", false, true, ""},
		{"*X25519:?secp384r1", ClassicalOnly, "X25519", true, false, "OpenSSL 3.5 prefixes"},
		{"X25519,P-256", ClassicalOnly, "X25519", true, false, "comma separated (Java style)"},
		{"x25519:SECP384R1", ClassicalOnly, "X25519", true, false, "case-insensitive"},
		{"DEFAULT:-X25519MLKEM768", HybridRemoved, "X25519MLKEM768", false, false, "explicit removal beats DEFAULT"},
		{"-SecP256r1MLKEM768:X25519", HybridRemoved, "SecP256r1MLKEM768", false, false, ""},
		{"!X25519MLKEM768:X25519", HybridRemoved, "X25519MLKEM768", false, false, ""},
		// silent
		{"?X25519MLKEM768/X25519:secp384r1:prime256v1", HybridOffered, "X25519MLKEM768", false, false, "hybrid first, OpenSSL 3.5 syntax"},
		{"X25519MLKEM768:X25519", HybridOffered, "X25519MLKEM768", false, false, ""},
		{"SecP384r1MLKEM1024", HybridOffered, "SecP384r1MLKEM1024", false, false, ""},
		{"auto", Silent, "", false, false, "nginx: use the library list"},
		{"DEFAULT", Silent, "", false, false, ""},
		{"DEFAULT:X25519", Silent, "", false, false, ""},
		{"X25519MLKEM768:-X25519MLKEM768", Silent, "", false, false, "offered and removed: do not guess"},
		{"", Silent, "", false, false, ""},
		{":::", Silent, "", false, false, ""},
		{"$curve", Silent, "", false, false, "variable"},
		{"${curve}", Silent, "", false, false, ""},
		{"{{ curve }}", Silent, "", false, false, "Jinja"},
		{"X25519:{{ extra }}", Silent, "", false, false, "template inside list"},
		{"<%= curve %>", Silent, "", false, false, "ERB"},
		{"X25519:mystery", Silent, "", false, false, "unrecognised group: do not guess"},
		{"mystery", Silent, "", false, false, ""},
		{"-X25519", Silent, "", false, false, "removing a classical group is not the finding"},
	}
	for _, tc := range cases {
		got := Classify(tc.list)
		if got.Outcome != tc.want {
			t.Errorf("Classify(%q) outcome = %d, want %d (%s)", tc.list, got.Outcome, tc.want, tc.comment)
			continue
		}
		if tc.want == Silent {
			continue
		}
		if got.Algorithm != tc.algo {
			t.Errorf("Classify(%q) algorithm = %q, want %q", tc.list, got.Algorithm, tc.algo)
		}
		if (got.OID != "") != tc.hasOID {
			t.Errorf("Classify(%q) OID = %q, want present=%v", tc.list, got.OID, tc.hasOID)
		}
		if got.DraftKyber != tc.draft {
			t.Errorf("Classify(%q) DraftKyber = %v, want %v", tc.list, got.DraftKyber, tc.draft)
		}
	}
}

func TestClassifyHostileLong(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("X25519:", 150000) // ~1 MiB
	if got := Classify(long); got.Outcome != ClassicalOnly {
		t.Fatalf("long list outcome = %d", got.Outcome)
	}
	if got := Classify(strings.Repeat(":", 1<<20)); got.Outcome != Silent {
		t.Fatalf("separator-only list outcome = %d", got.Outcome)
	}
}
