// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope-common/finding"
)

func newScanCmd() *cobra.Command {
	var (
		format string
		output string
	)
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a path for quantum-vulnerable cryptography in infrastructure configs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := os.Stat(args[0]); err != nil {
				return err
			}
			if err := validateFormat(format); err != nil {
				return err
			}

			// Scanner surfaces are not implemented yet. Keep the shared
			// finding type in the compile graph so the module dependency
			// is real, and report zero findings with exit 0.
			var findings []finding.Finding
			body := []byte(fmt.Sprintf("pqcscope-infra: not implemented yet\n%d findings\n", len(findings)))
			return writeOutput(cmd.OutOrStdout(), output, body)
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, sarif, or cbom")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	return cmd
}

func validateFormat(format string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "txt", "md", "sarif", "cbom":
		return nil
	default:
		return fmt.Errorf("unknown --format %q (want text, sarif, or cbom)", format)
	}
}

func writeOutput(w io.Writer, path string, body []byte) error {
	if path == "" {
		_, err := w.Write(body)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, body, 0o644)
}
