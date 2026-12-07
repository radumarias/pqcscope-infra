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

	"github.com/radumarias/pqcscope-infra/internal/certscan"
)

func newScanCmd() *cobra.Command {
	var (
		format string
		output string
	)
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a path for quantum-vulnerable cryptography in infrastructure configs",
		Long: "Scan a path for committed certificate and key material (PEM and DER, plus PEM blocks in text files).\n\n" +
			"Implemented so far: the certificate and key inventory. Other surfaces are not scanned yet.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := os.Stat(args[0]); err != nil {
				return err
			}
			if err := validateFormat(format); err != nil {
				return err
			}

			rep, err := certscan.Scan(args[0])
			if err != nil {
				return err
			}
			var body []byte
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "sarif":
				body, err = certscan.SARIF(rep)
				if err != nil {
					return err
				}
			case "cbom":
				// CycloneDX output is not written yet; say so rather than
				// emit an empty document.
				body = []byte("pqcscope-infra: cbom output not implemented yet\n")
			default:
				body = certscan.Text(rep)
			}
			return writeOutput(cmd.OutOrStdout(), output, body)
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text or sarif (cbom is not implemented yet)")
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
