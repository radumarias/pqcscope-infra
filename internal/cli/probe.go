// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/radumarias/pqcscope-infra/internal/probe"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/targets"
)

func newProbeCmd() *cobra.Command {
	var (
		targetsFile string
		explicit    []string
		format      string
		output      string
		failOn      string
		timeout     time.Duration
	)
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Live TLS and SSH key-exchange probe of confirmed targets (opt-in)",
		Long: "probe connects to the endpoints you list and rates their key exchange: classical, pq-offered, pq-preferred or pq-required.\n\n" +
			"It is opt-in and never runs by default: it contacts only targets given with --target (tls://host:port, ssh://host:port) or the entries marked " +
			"confirmed: true in a targets file (--targets, usually " + targets.DefaultTargetsFile + ", reviewed in a pull request). Wildcards, CIDR blocks and " +
			"address ranges are rejected. TLS gets three handshakes per target (hybrid only, classical only, both); SSH gets an identification line and the " +
			"server's KEXINIT is read, then the connection is closed. Certificates are not validated and no application data is sent.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if failOn != "" && result.SeverityRank(failOn) < 0 {
				return fmt.Errorf("unknown --fail-on %q (want info, low, medium, high, or critical)", failOn)
			}
			f := strings.ToLower(format)
			if f != "text" && f != "json" {
				return fmt.Errorf("unknown --format %q (want text or json)", format)
			}
			var ts []targets.Target
			unconfirmed := 0
			if targetsFile != "" {
				data, err := os.ReadFile(targetsFile)
				if err != nil {
					return err
				}
				ts, unconfirmed, err = targets.LoadConfirmed(data)
				if err != nil {
					return err
				}
			}
			for _, e := range explicit {
				t, err := targets.ParseTarget(e)
				if err != nil {
					return err
				}
				ts = append(ts, t)
			}
			if len(ts) == 0 {
				return probe.ErrNoTargets
			}
			if len(ts) > targets.MaxTargets {
				return fmt.Errorf("%d targets, at most %d per run", len(ts), targets.MaxTargets)
			}
			rs := probe.Run(context.Background(), ts, probe.Options{Timeout: timeout})
			findings := probe.Findings(rs)
			result.Sort(findings)
			var body []byte
			if f == "json" {
				b, err := json.MarshalIndent(struct {
					Results  []probe.Result  `json:"results"`
					Findings []result.Result `json:"findings"`
				}{rs, findings}, "", "  ")
				if err != nil {
					return err
				}
				body = append(b, '\n')
			} else {
				body = probeText(rs, findings, unconfirmed)
			}
			if err := writeOutput(cmd.OutOrStdout(), output, body); err != nil {
				return err
			}
			if failOn != "" && result.AtOrAbove(findings, failOn) {
				return &ExitError{Code: 2, Message: fmt.Sprintf("findings at or above %s severity", strings.ToLower(failOn))}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets", "", "Targets file; only entries with confirmed: true are probed (e.g. "+targets.DefaultTargetsFile+")")
	cmd.Flags().StringArrayVar(&explicit, "target", nil, "Explicit target, tls://host:port[?sni=name] or ssh://host:port (repeatable)")
	cmd.Flags().StringVar(&format, "format", "text", "Output format: text or json")
	cmd.Flags().StringVar(&output, "output", "", "Write the report to this file (default: stdout)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with status 2 if any finding is at or above this severity")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "Timeout per connection")
	return cmd
}

func probeText(rs []probe.Result, findings []result.Result, unconfirmed int) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "Probed %d target(s)", len(rs))
	if unconfirmed > 0 {
		fmt.Fprintf(&b, "; %d unconfirmed entr%s skipped", unconfirmed, map[bool]string{true: "y", false: "ies"}[unconfirmed == 1])
	}
	b.WriteString(".\n\n")
	for _, r := range rs {
		fmt.Fprintf(&b, "  %-14s %s", r.Rating, r.Target)
		switch {
		case r.Error != "":
			fmt.Fprintf(&b, "  (%s)", r.Error)
		case r.Target.Protocol == "tls":
			fmt.Fprintf(&b, "  %s %s; hybrid-only %s, classical-only %s", r.Version, r.Group, okStr(r.PQOnly), okStr(r.Classic))
		default:
			fmt.Fprintf(&b, "  kex %s", r.Group)
		}
		b.WriteString("\n")
	}
	if len(findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range findings {
			fmt.Fprintf(&b, "  [%s] %s: %s\n", f.Severity, f.RuleID, f.Message)
		}
	}
	return []byte(b.String())
}

func okStr(ok bool) string {
	if ok {
		return "ok"
	}
	return "failed"
}
