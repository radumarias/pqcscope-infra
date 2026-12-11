// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"strings"
	"testing"
)

func TestAnalyze(t *testing.T) {
	t.Parallel()
	key := "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
	src := "[Interface]\nPrivateKey = " + key + "\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
	rs := Analyze("wg0.conf", []byte(src))
	if len(rs) != 2 {
		t.Fatalf("got %d results", len(rs))
	}
	for _, r := range rs {
		if strings.Contains(r.Message, key) || strings.Contains(r.Recommendation, key) {
			t.Error("finding leaks the private key")
		}
		if err := r.Finding.Validate(); err != nil {
			t.Error(err)
		}
	}
	if rs := Analyze("wg.conf", []byte("[Interface]\nPrivateKey = {{ k }}\n")); len(rs) != 0 {
		t.Errorf("templated key reported: %+v", rs)
	}
}
