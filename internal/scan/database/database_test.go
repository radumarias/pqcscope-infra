// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package database

import "testing"

func TestLacks13(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"TLSv1.2": true, "TLSv1.2,TLSv1.3": false, "TLSv1,TLSv1.1": true, "": false, "TLSv1.2 ${X}": false,
	} {
		if got := lacks13(in, ","); got != want {
			t.Errorf("lacks13(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestNginxSyntaxIgnored(t *testing.T) {
	t.Parallel()
	if rs := Analyze("site.conf", []byte("ssl_ecdh_curve X25519:prime256v1;\n")); len(rs) != 0 {
		t.Errorf("nginx directive reported as PostgreSQL: %+v", rs)
	}
	rs := Analyze("postgresql.conf", []byte("ssl_ecdh_curve = 'prime256v1'\n"))
	if len(rs) != 1 || rs[0].Algorithm != "P-256" {
		t.Fatalf("got %+v", rs)
	}
	if err := rs[0].Finding.Validate(); err != nil {
		t.Error(err)
	}
}
