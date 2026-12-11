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
	os.Exit(m.Run())
}
