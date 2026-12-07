// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/version"
)

// SeverityRank returns info=0 ... critical=4, or -1 for an unknown name.
func SeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return 0
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return -1
}

// Text renders the report for people: an inventory, the findings by severity
// then path, and what was not assessed. The output is deterministic.
//
// The header contains "not implemented yet" because only the certificate
// surface exists in this package; the combined scan command uses Inventory
// instead and prints findings through the shared report package.
func Text(r Report) []byte {
	var b bytes.Buffer
	b.WriteString("pqcscope-infra: certificate and key inventory (other scanners not implemented yet)\n")
	writeInventory(&b, r)

	rs := append([]Result(nil), r.Results...)
	sort.SliceStable(rs, func(i, j int) bool {
		a, bb := SeverityRank(rs[i].Severity), SeverityRank(rs[j].Severity)
		if a != bb {
			return a > bb
		}
		if rs[i].File != rs[j].File {
			return rs[i].File < rs[j].File
		}
		if rs[i].Line != rs[j].Line {
			return rs[i].Line < rs[j].Line
		}
		return rs[i].RuleID < rs[j].RuleID
	})
	if len(rs) > 0 {
		b.WriteString("\nfindings:\n")
		for _, f := range rs {
			fmt.Fprintf(&b, "  [%s] %s %s\n      %s\n      fix: %s\n", f.Severity, location(f.File, f.Line), f.RuleID, f.Message, f.Recommendation)
		}
	}
	writeSkipped(&b, r)
	fmt.Fprintf(&b, "\n%d findings\n", len(r.Results))
	return b.Bytes()
}

// Inventory renders only the inventory and the not-assessed list, without the
// findings. The scan command prints it after the shared findings report, so
// certificates, public keys, private keys and CRLs stay visible as separate
// kinds. It returns nil when no certificate or key material was seen.
func Inventory(r Report) []byte {
	if len(r.Items) == 0 && len(r.Skipped) == 0 {
		return nil
	}
	var b bytes.Buffer
	b.WriteString("\ncertificate and key inventory\n")
	writeInventory(&b, r)
	writeSkipped(&b, r)
	return b.Bytes()
}

func writeInventory(b *bytes.Buffer, r Report) {
	c := r.Counts()
	fmt.Fprintf(b, "scanned %d files: %d certificates, %d public keys, %d private keys, %d CRLs\n",
		r.FilesScanned, c[KindCertificate], c[KindPublicKey], c[KindPrivateKey], c[KindCRL])

	if len(r.Items) > 0 {
		b.WriteString("\ninventory:\n")
		for _, it := range r.Items {
			fmt.Fprintf(b, "  %s  %s  %s", location(it.Path, it.Line), it.Kind, algLabel(it))
			if it.Kind == KindCertificate {
				role := "leaf"
				switch {
				case it.IsCA && it.SelfSigned:
					role = "root CA"
				case it.IsCA:
					role = "CA"
				case it.SelfSigned:
					role = "self-signed"
				}
				fmt.Fprintf(b, "  %s  subject %s  issuer %s  not-after %s", role, it.Subject, it.Issuer, it.NotAfter.Format("2006-01-02"))
			}
			if it.Kind == KindCRL {
				fmt.Fprintf(b, "  issuer %s  signature %s", it.Issuer, it.SigAlg)
			}
			if it.Kind == KindPrivateKey {
				b.WriteString("  (key bytes not shown)")
				if it.Encrypted {
					b.WriteString("  passphrase protected")
				}
			}
			b.WriteByte('\n')
		}
	}
}

func writeSkipped(b *bytes.Buffer, r Report) {
	if len(r.Skipped) > 0 {
		b.WriteString("\nnot assessed:\n")
		for _, s := range r.Skipped {
			fmt.Fprintf(b, "  %s  %s\n", location(s.Path, s.Line), s.Reason)
		}
	}
}

func location(path string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", path, line)
	}
	return path
}

func algLabel(it Item) string {
	switch {
	case it.Family == familyECDSA && it.Curve != "":
		return "ECDSA " + it.Curve
	case it.Family == familyRSA && it.KeyBits > 0:
		return fmt.Sprintf("RSA-%d", it.KeyBits)
	}
	return it.Algorithm
}

// AtOrAbove reports whether any finding has a severity at or above min.
func (r Report) AtOrAbove(min string) bool {
	want := SeverityRank(min)
	if want < 0 {
		return false
	}
	for _, f := range r.Results {
		if SeverityRank(f.Severity) >= want {
			return true
		}
	}
	return false
}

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
	Invocations []sarifInvocation `json:"invocations"`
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
	StartLine int `json:"startLine"`
}

func sarifLoc(path string, line int) sarifLocation {
	p := sarifPhysical{ArtifactLocation: sarifArtifact{URI: (&url.URL{Path: path}).EscapedPath(), URIBaseID: "%SRCROOT%"}}
	if line > 0 {
		p.Region = &sarifRegion{StartLine: line}
	}
	return sarifLocation{PhysicalLocation: p}
}

// SARIF renders the findings as a SARIF 2.1.0 log. Material that was not
// assessed is listed as tool execution notifications. The output is
// deterministic and never contains key material.
func SARIF(r Report) ([]byte, error) {
	all := Rules()
	index := map[string]int{}
	drules := make([]sarifRule, 0, len(all))
	for i, ru := range all {
		index[ru.ID] = i
		drules = append(drules, sarifRule{
			ID:                   ru.ID,
			Name:                 ru.ID,
			ShortDescription:     sarifText{ru.Title},
			FullDescription:      sarifText{ru.Description},
			Help:                 sarifText{"Sources: " + strings.Join(ru.Sources, "; ")},
			DefaultConfiguration: sarifRuleConfig{Level: sarifLevel(ru.Severity)},
			Properties: map[string]any{
				"tags":              []string{"security", "post-quantum", ru.Priority, "certificates"},
				"precision":         "high",
				"security-severity": securitySeverity(ru.Severity),
			},
		})
	}
	results := make([]sarifResult, 0, len(r.Results))
	for _, f := range r.Results {
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			RuleIndex: index[f.RuleID],
			Level:     sarifLevel(f.Severity),
			Message:   sarifText{f.Message + " " + f.Recommendation},
			Locations: []sarifLocation{sarifLoc(f.File, f.Line)},
			PartialFingerprints: map[string]string{
				"pqcscopeInfra/v1": fingerprint(f),
			},
			Properties: map[string]any{
				"severity":  f.Severity,
				"algorithm": f.Algorithm,
				"oid":       f.OID,
				"category":  string(f.Category),
				"verdict":   string(f.Verdict),
			},
		})
	}
	var notes []sarifNotification
	for _, s := range r.Skipped {
		notes = append(notes, sarifNotification{
			Level:     "note",
			Message:   sarifText{"Not assessed: " + s.Reason},
			Locations: []sarifLocation{sarifLoc(s.Path, s.Line)},
		})
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:        sarifTool{Driver: sarifDriver{Name: "pqcscope-infra", Version: version.Version, InformationURI: infoURI, Rules: drules}},
			Results:     results,
			Invocations: []sarifInvocation{{ExecutionSuccessful: true, Notifications: notes}},
		}},
	}
	b, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// fingerprint is stable across line moves: it covers the rule, file, key
// description and message, not the line number.
func fingerprint(f Result) string {
	h := sha256.Sum256([]byte(strings.Join([]string{f.RuleID, f.File, f.API, f.Algorithm, f.Message}, "\x00")))
	return hex.EncodeToString(h[:16])
}

func sarifLevel(sev string) string {
	switch SeverityRank(sev) {
	case 4, 3:
		return "error"
	case 2:
		return "warning"
	default:
		return "note"
	}
}

func securitySeverity(sev string) string {
	switch SeverityRank(sev) {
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
