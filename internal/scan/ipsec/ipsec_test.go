// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package ipsec

import "testing"

func TestClassicalOnly(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		"aes256-sha256-modp2048":                            true,
		"aes256-sha256-modp2048,aes128-sha256-ecp256":       true,
		"aes256-sha256-modp2048,aes256-x25519-ke1_mlkem768": false,
		"aes256-sha256":                                     false,
		"default":                                           false,
		"aes256-sha2;dh19":                                  true,
		"aes256-sha2-mlkem768":                              false,
		"aes256-sha512-modp3072-ke1_modp4096":               true,
		"aes128-x25519-ke1_modp4096-ke3_mlkem768":           false,
		"{{ ike }}":                                         false,
	} {
		if _, got := classicalOnly(in); got != want {
			t.Errorf("classicalOnly(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIKEv1Variants(t *testing.T) {
	t.Parallel()
	src := "conn a\n  ikev2=no\nconn b\n  ikev2=insist\nconnections {\n  c {\n    version = 1\n  }\n}\n"
	rs := Analyze("ipsec.conf", []byte(src))
	if len(rs) != 2 || rs[0].Line != 2 || rs[1].Line != 7 {
		t.Fatalf("got %+v", rs)
	}
	for _, r := range rs {
		if err := r.Finding.Validate(); err != nil {
			t.Error(err)
		}
	}
}
