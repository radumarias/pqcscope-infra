// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"bytes"
	"fmt"
)

// Summary renders the file count and the Not assessed list. The combined scan
// appends it to the shared text report.
func Summary(rep *Report) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Kubernetes, Helm and cert-manager files scanned: %d\n", rep.FilesScanned)
	if len(rep.NotAssessed) > 0 {
		b.WriteString("Not assessed (Kubernetes, Helm, cert-manager):\n")
		for _, n := range rep.NotAssessed {
			loc := n.Path
			if n.Line > 0 {
				loc = fmt.Sprintf("%s:%d", n.Path, n.Line)
			}
			fmt.Fprintf(&b, "  %s: %s\n", loc, n.Reason)
		}
	}
	return b.Bytes()
}
