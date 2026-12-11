// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package openvpn

import "testing"

func TestAnalyze(t *testing.T) {
	t.Parallel()
	src := "ecdh-curve prime256v1\ntls-groups \"${GROUPS}\"\ntls-version-max 1.3 or-highest\n;tls-version-max 1.2\n"
	rs := Analyze("c.ovpn", []byte(src))
	if len(rs) != 1 || rs[0].Line != 1 || rs[0].Algorithm != "P-256" {
		t.Fatalf("got %+v", rs)
	}
	if err := rs[0].Finding.Validate(); err != nil {
		t.Error(err)
	}
}
