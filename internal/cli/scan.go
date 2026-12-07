// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/tfscan"
)

func newScanCmd() *cobra.Command {
	var (
		format string
		output string
		failOn string
	)
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a path for quantum-vulnerable cryptography in infrastructure configs",
		Long: "Scan a path for quantum-vulnerable cryptography in infrastructure configs.\n\n" +
			"Implemented so far: Terraform (.tf) for AWS load balancer listener ssl_policy, ACM key_algorithm and the " +
			"hashicorp/tls provider. Other surfaces are not scanned yet.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := os.Stat(args[0]); err != nil {
				return err
			}
			f, err := normalizeFormat(format)
			if err != nil {
				return err
			}
			if failOn != "" && result.SeverityRank(failOn) < 0 {
				return fmt.Errorf("unknown --fail-on %q (want info, low, medium, high, or critical)", failOn)
			}

			rep, err := tfscan.Scan(args[0])
			if err != nil {
				return err
			}

			var body []byte
			switch f {
			case "text":
				body = tfscan.Text(rep)
			case "sarif":
				body, err = tfscan.SARIF(rep)
				if err != nil {
					return err
				}
			}
			if err := writeOutput(cmd.OutOrStdout(), output, body); err != nil {
				return err
			}
			if failOn != "" && result.AtOrAbove(rep.Results, failOn) {
				return &ExitError{Code: 2, Message: fmt.Sprintf("findings at or above %s severity", strings.ToLower(failOn))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text or sarif (cbom is not implemented yet)")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with status 2 if any finding is at or above this severity (info, low, medium, high, critical)")
	return cmd
}

// normalizeFormat maps accepted spellings to "text" or "sarif".
func normalizeFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "txt", "md":
		return "text", nil
	case "sarif":
		return "sarif", nil
	case "cbom", "cyclonedx":
		return "", errors.New("--format cbom is not implemented for Terraform findings yet (use text or sarif)")
	default:
		return "", fmt.Errorf("unknown --format %q (want text or sarif)", format)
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
