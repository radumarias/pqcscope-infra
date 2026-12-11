// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope-infra/internal/version"
)

// NewRoot builds the pqcscope-infra command tree.
func NewRoot() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "pqcscope-infra",
		Short:         "Inventory quantum-vulnerable cryptography in infrastructure and DevOps configs",
		Long:          "pqcscope-infra is a SonarQube-free scanner for quantum-vulnerable cryptography in Terraform, Ansible, Nginx/HAProxy, Kubernetes/Helm, certificates, and VPN/IPsec/SSH configs. It emits a CycloneDX 1.7 CBOM with algorithm OIDs, SARIF, and a prioritized human report. Detection is rule-based; there is no LLM in the scan path.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.AddCommand(newScanCmd(), newProbeCmd(), newVersionCmd())
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the pqcscope-infra version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Printf("pqcscope-infra %s\n", version.Version)
		},
	}
}
