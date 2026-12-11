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
	"github.com/radumarias/pqcscope-infra/internal/k8sscan"
	"github.com/radumarias/pqcscope-infra/internal/report"
	"github.com/radumarias/pqcscope-infra/internal/report/cbom"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/scan"
	"github.com/radumarias/pqcscope-infra/internal/targets"
	"github.com/radumarias/pqcscope-infra/internal/tfscan"
	"github.com/radumarias/pqcscope-infra/internal/version"
)

func newScanCmd() *cobra.Command {
	var (
		format   string
		output   string
		failOn   string
		noRender bool
		emit     string
	)
	cmd := &cobra.Command{
		Use:   "scan <path>",
		Short: "Scan a path for quantum-vulnerable cryptography in infrastructure configs",
		Long: "Scan a path for infrastructure configuration that disables or omits hybrid post-quantum key exchange, " +
			"for committed certificate and key material, and for quantum-vulnerable TLS settings in Terraform.\n\n" +
			"Implemented so far: nginx ssl_ecdh_curve, OpenSSH KexAlgorithms, HAProxy, Apache httpd, Caddy and Envoy TLS groups and protocol ceilings, Ansible variables and tasks, IPsec, OpenVPN and WireGuard, PostgreSQL, MySQL, Redis and MongoDB TLS settings, the certificate and key inventory " +
			"(including the ECDSA P-256 CA check), and Terraform (.tf) for AWS load balancer listener ssl_policy, " +
			"ACM key_algorithm and the hashicorp/tls provider, Azure Key Vault and Google Cloud KMS / CA Service keys, and Kubernetes manifests, Helm charts and cert-manager resources (TLS Secrets, " +
			"ingress-nginx TLS settings, cert-manager private keys). Other surfaces are not scanned yet.",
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

			results, stats, err := scan.Scan(args[0])
			if err != nil {
				return err
			}
			// Certificate findings share the result type, severity gate and
			// report writers with the config detectors.
			certs, err := certscan.Scan(args[0])
			if err != nil {
				return err
			}
			// Terraform findings use the same result type too.
			tf, err := tfscan.Scan(args[0])
			if err != nil {
				return err
			}
			results = append(results, tf.Results...)
			// Kubernetes, Helm and cert-manager findings too.
			k8s, err := k8sscan.ScanWith(args[0], k8sscan.Options{Render: !noRender && k8sscan.DefaultOptions().Render})
			if err != nil {
				return err
			}
			results = append(results, k8s.Results...)
			config := append([]result.Result(nil), results...)
			results = append(results, certs.Results...)
			result.Sort(results)

			var body []byte
			switch f {
			case "text":
				body = report.TextWithCerts(results, stats, certs.FilesScanned)
				if tf.FilesScanned > 0 || len(tf.NotAssessed) > 0 {
					body = append(body, tfscan.Summary(tf)...)
				}
				if k8s.FilesScanned > 0 || len(k8s.NotAssessed) > 0 {
					body = append(body, k8sscan.Summary(k8s)...)
				}
				body = append(body, certscan.Inventory(certs)...)
				body = append(body, report.RatingsText(append(append([]scan.Rating(nil), stats.Ratings...), scan.RatingsFrom(results)...))...)
				body = append(body, targets.Summary(stats.Candidates, emit)...)
			case "sarif":
				extra := report.Extra{Rules: append(append(certscan.Rules(), tfscan.Rules()...), k8sscan.Rules()...)}
				for _, sk := range certs.Skipped {
					extra.NotAssessed = append(extra.NotAssessed, report.NotAssessed{Path: sk.Path, Line: sk.Line, Reason: sk.Reason})
				}
				for _, na := range tf.NotAssessed {
					extra.NotAssessed = append(extra.NotAssessed, report.NotAssessed{Path: na.Path, Line: na.Line, Reason: na.Reason})
				}
				for _, na := range k8s.NotAssessed {
					extra.NotAssessed = append(extra.NotAssessed, report.NotAssessed{Path: na.Path, Line: na.Line, Reason: na.Reason})
				}
				body, err = report.SARIFWith(results, extra)
				if err != nil {
					return err
				}
			case "cbom":
				body, err = cbom.Render(cbom.Meta{ToolName: "pqcscope-infra", ToolVersion: version.Version, Target: args[0]}, config, certs)
				if err != nil {
					return err
				}
			}
			if emit != "" {
				// Candidates are written to their own file and never affect
				// the report's findings or --fail-on.
				cb, err := targets.MarshalCandidates(stats.Candidates)
				if err != nil {
					return err
				}
				if err := writeOutput(nil, emit, cb); err != nil {
					return err
				}
			}
			if err := writeOutput(cmd.OutOrStdout(), output, body); err != nil {
				return err
			}
			if failOn != "" && result.AtOrAbove(results, failOn) {
				return &ExitError{Code: 2, Message: fmt.Sprintf("findings at or above %s severity", strings.ToLower(failOn))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text, sarif, or cbom (CycloneDX 1.7 JSON)")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().BoolVar(&noRender, "no-render", false, "Do not run helm template, kustomize build or kubectl kustomize; read charts and overlays with the built-in parser (also PQCSCOPE_INFRA_NO_RENDER=1)")
	cmd.Flags().StringVar(&emit, "emit-targets", "", "Also write probe-target candidates (YAML) to this file. Nothing is probed; see docs/probe.md")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with status 2 if any finding is at or above this severity (info, low, medium, high, critical)")
	return cmd
}

// normalizeFormat maps accepted spellings to "text", "sarif" or "cbom".
func normalizeFormat(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text", "txt", "md":
		return "text", nil
	case "sarif":
		return "sarif", nil
	case "cbom", "cyclonedx":
		return "cbom", nil
	default:
		return "", fmt.Errorf("unknown --format %q (want text, sarif, or cbom)", format)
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
