// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"os"
	"testing"
)

// TestMain pins the clock the certificate expiry checks use.
func TestMain(m *testing.M) {
	os.Setenv("PQCSCOPE_INFRA_NOW", "2026-12-11T00:00:00Z")
	os.Exit(m.Run())
}
