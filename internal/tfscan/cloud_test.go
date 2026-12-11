// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import "testing"

func TestKMSAlgorithm(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"EC_SIGN_P256_SHA256": "ECDSA P-256", "EC_SIGN_P384_SHA384": "ECDSA P-384", "RSA_SIGN_PSS_2048_SHA256": "RSA-2048",
		"RSA_DECRYPT_OAEP_4096_SHA256": "RSA-4096", "EC_SIGN_ED25519": "Ed25519", "GOOGLE_SYMMETRIC_ENCRYPTION": "", "HMAC_SHA256": "",
		"PQ_SIGN_ML_DSA_65": "",
	} {
		got, _, _, _ := kmsAlgorithm(in)
		if got != want {
			t.Errorf("kmsAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}
}
