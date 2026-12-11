// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/version"
)

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	infoURI     = "https://github.com/radumarias/pqcscope-infra"
)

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
	PartialFingerprints map[string]string `json:"partialFingerprints"`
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
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

// NotAssessed is material a scanner saw but could not assess. It is written as
// a SARIF toolExecutionNotification so a clean report is not mistaken for a
// complete one.
type NotAssessed struct {
	Path   string
	Line   int // 0 if unknown
	Reason string
}

// Extra carries what the nginx/sshd scan does not know about: the rules of the
// other detectors (for example the certificate rules) and what they could not
// assess.
type Extra struct {
	Rules       []rules.Rule
	NotAssessed []NotAssessed
}

// SARIF renders results as a SARIF 2.1.0 log. Output is deterministic.
func SARIF(rs []result.Result) ([]byte, error) { return SARIFWith(rs, Extra{}) }

// SARIFWith renders results from every detector as one SARIF 2.1.0 log. The
// rules in extra follow the built-in ones, and results are matched to rules by
// id, so findings from all detectors share one rule table.
func SARIFWith(rs []result.Result, extra Extra) ([]byte, error) {
	all := append(rules.All(), extra.Rules...)
	index := map[string]int{}
	drules := make([]sarifRule, 0, len(all))
	for i, r := range all {
		index[r.ID] = i
		drules = append(drules, sarifRule{
			ID:                   r.ID,
			Name:                 r.ID,
			ShortDescription:     sarifText{r.Title},
			FullDescription:      sarifText{r.Description},
			Help:                 sarifText{"Sources: " + strings.Join(r.Sources, "; ")},
			DefaultConfiguration: sarifRuleConfig{Level: level(r.Severity)},
			Properties: map[string]any{
				"tags":              []string{"security", "post-quantum", r.Priority, r.Surface},
				"precision":         "high",
				"security-severity": securitySeverity(r.Severity),
			},
		})
	}
	results := make([]sarifResult, 0, len(rs))
	for _, r := range rs {
		res := sarifResult{
			RuleID:    r.RuleID,
			RuleIndex: index[r.RuleID],
			Level:     level(r.Severity),
			Message:   sarifText{r.Message + " " + r.Recommendation},
			PartialFingerprints: map[string]string{
				"pqcscopeInfra/v1": fingerprint(r),
			},
			Properties: map[string]any{
				"severity":  r.Severity,
				"algorithm": r.Algorithm,
				"oid":       r.OID,
				"category":  string(r.Category),
				"verdict":   string(r.Verdict),
			},
		}
		loc := sarifPhysical{ArtifactLocation: sarifArtifact{URI: (&url.URL{Path: r.File}).EscapedPath(), URIBaseID: "%SRCROOT%"}}
		if r.Line > 0 {
			loc.Region = &sarifRegion{StartLine: r.Line, StartColumn: r.Column}
		}
		res.Locations = []sarifLocation{{PhysicalLocation: loc}}
		results = append(results, res)
	}
	run := sarifRun{
		Tool:    sarifTool{Driver: sarifDriver{Name: "pqcscope-infra", Version: version.Version, InformationURI: infoURI, Rules: drules}},
		Results: results,
	}
	if len(extra.NotAssessed) > 0 {
		notes := make([]sarifNotification, 0, len(extra.NotAssessed))
		for _, n := range extra.NotAssessed {
			loc := sarifPhysical{ArtifactLocation: sarifArtifact{URI: (&url.URL{Path: n.Path}).EscapedPath(), URIBaseID: "%SRCROOT%"}}
			if n.Line > 0 {
				loc.Region = &sarifRegion{StartLine: n.Line}
			}
			notes = append(notes, sarifNotification{
				Level:     "note",
				Message:   sarifText{"Not assessed: " + n.Reason},
				Locations: []sarifLocation{{PhysicalLocation: loc}},
			})
		}
		run.Invocations = []sarifInvocation{{ExecutionSuccessful: true, Notifications: notes}}
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// fingerprint is stable across line moves: it covers the rule, file, API and
// the offending value, not the line number.
func fingerprint(r result.Result) string {
	h := sha256.Sum256([]byte(strings.Join([]string{r.RuleID, r.File, r.API, r.Algorithm, r.Message}, "\x00")))
	return hex.EncodeToString(h[:16])
}

func level(sev string) string {
	switch result.SeverityRank(sev) {
	case 4, 3:
		return "error"
	case 2:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity maps to the bands GitHub code scanning documents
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
