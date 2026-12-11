// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/version"
)

// Text renders the report as plain text. The output is stable: the same scan
// always gives the same bytes.
func Text(rep *Report) []byte {
	var b bytes.Buffer
	b.WriteString("pqcscope-infra: Terraform scan\n")
	counts := map[string]int{}
	for _, r := range rep.Results {
		sev := strings.ToLower(r.Severity)
		counts[sev]++
		loc := r.File
		if r.Line > 0 {
			loc = fmt.Sprintf("%s:%d", r.File, r.Line)
		}
		fmt.Fprintf(&b, "%s: [%s] %s\n", loc, sev, r.RuleID)
		fmt.Fprintf(&b, "    %s\n", r.Message)
		if r.Recommendation != "" {
			fmt.Fprintf(&b, "    fix: %s\n", r.Recommendation)
		}
	}
	fmt.Fprintf(&b, "%d findings", len(rep.Results))
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", s, counts[s]))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(parts, ", "))
	}
	b.WriteString("\n")
	b.Write(Summary(rep))
	return b.Bytes()
}

// Summary renders the Terraform file count and the Not assessed list. The
// combined scan appends it to the shared text report.
func Summary(rep *Report) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "Terraform files scanned: %d\n", rep.FilesScanned)
	if len(rep.NotAssessed) > 0 {
		b.WriteString("Not assessed:\n")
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

// SARIF 2.1.0 types: only the parts this scanner fills in.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Results     []sarifResult     `json:"results"`
	Invocations []sarifInvocation `json:"invocations,omitempty"`
}

type sarifInvocation struct {
	ExecutionSuccessful bool                `json:"executionSuccessful"`
	Notifications       []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string          `json:"id"`
	Name                 string          `json:"name"`
	ShortDescription     sarifText       `json:"shortDescription"`
	FullDescription      sarifText       `json:"fullDescription"`
	Help                 sarifText       `json:"help"`
	HelpURI              string          `json:"helpUri,omitempty"`
	DefaultConfiguration sarifRuleConfig `json:"defaultConfiguration"`
	Properties           map[string]any  `json:"properties"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// SARIF renders the report as SARIF 2.1.0. Rules carry their sources as
// helpUri and properties.sources; not-assessed items become tool execution
// notifications.
func SARIF(rep *Report) ([]byte, error) {
	rules := Rules()
	idx := map[string]int{}
	sr := make([]sarifRule, 0, len(rules))
	for i, r := range rules {
		idx[r.ID] = i
		help := r.Description
		uri := ""
		for _, s := range r.Sources {
			if strings.HasPrefix(s, "https://") {
				uri = s
				break
			}
		}
		sr = append(sr, sarifRule{
			ID:                   r.ID,
			Name:                 r.ID,
			ShortDescription:     sarifText{r.Title},
			FullDescription:      sarifText{r.Description},
			Help:                 sarifText{help},
			HelpURI:              uri,
			DefaultConfiguration: sarifRuleConfig{Level: level(r.Severity)},
			Properties: map[string]any{
				"surface":           r.Surface,
				"priority":          r.Priority,
				"security-severity": securitySeverity(r.Severity),
				"sources":           r.Sources,
			},
		})
	}
	results := make([]sarifResult, 0, len(rep.Results))
	for _, r := range rep.Results {
		loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: r.File}}}
		if r.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: r.Line, StartColumn: r.Column}
		}
		msg := r.Message
		if r.Recommendation != "" {
			msg += " Fix: " + r.Recommendation
		}
		h := sha256.Sum256([]byte(r.RuleID + "\x00" + r.File + "\x00" + r.API + "\x00" + r.Algorithm))
		results = append(results, sarifResult{
			RuleID:    r.RuleID,
			RuleIndex: idx[r.RuleID],
			Level:     level(r.Severity),
			Message:   sarifText{msg},
			Locations: []sarifLocation{loc},
			// Independent of the line number, so moving a block does not
			// change the identity of the finding.
			PartialFingerprints: map[string]string{"pqcscopeInfra/v1": hex.EncodeToString(h[:16])},
			Properties: map[string]any{
				"algorithm": r.Algorithm,
				"verdict":   string(r.Verdict),
				"category":  string(r.Category),
				"priority":  r.Priority,
				"api":       r.API,
			},
		})
	}
	inv := sarifInvocation{ExecutionSuccessful: true}
	for _, n := range rep.NotAssessed {
		sn := sarifNotification{Level: "note", Message: sarifText{"Not assessed: " + n.Reason}}
		l := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: n.Path}}}
		if n.Line > 0 {
			l.PhysicalLocation.Region = &sarifRegion{StartLine: n.Line}
		}
		sn.Locations = []sarifLocation{l}
		inv.Notifications = append(inv.Notifications, sn)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "pqcscope-infra",
				Version:        version.Version,
				InformationURI: "https://github.com/radumarias/pqcscope-infra",
				Rules:          sr,
			}},
			Results:     results,
			Invocations: []sarifInvocation{inv},
		}},
	}
	out, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func level(sev string) string {
	switch result.SeverityRank(sev) {
	case 4, 3:
		return "error"
	case 2, 1:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is the GitHub code scanning score band
// (critical above 9.0, high 7.0–8.9, medium 4.0–6.9, low 0.1–3.9).
func securitySeverity(sev string) string {
	switch result.SeverityRank(sev) {
	case 4:
		return "9.5"
	case 3:
		return "8.0"
	case 2:
		return "5.5"
	case 1:
		return "2.0"
	default:
		return "0.0"
	}
}
