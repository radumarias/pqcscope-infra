// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import "fmt"

// ExitError is a sentinel used to end the process with a specific status.
// Scan will use code 2 when --fail-on is tripped; other errors use code 1.
type ExitError struct {
	Code    int
	Message string
}

func (e *ExitError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit status %d", e.Code)
}
