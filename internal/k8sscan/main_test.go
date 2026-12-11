// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"os"
	"testing"
)

// TestMain turns off helm and kustomize rendering so results do not depend on
// which tools the machine has; render tests opt back in.
func TestMain(m *testing.M) {
	os.Setenv("PQCSCOPE_INFRA_NO_RENDER", "1")
	os.Setenv("PQCSCOPE_INFRA_NOW", "2026-12-11T00:00:00Z") // expiry checks are relative to now
	os.Exit(m.Run())
}
