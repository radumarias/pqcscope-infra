// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package tlsfind builds the findings shared by the TLS-terminating proxy
// detectors: a key-exchange group list with no ML-KEM hybrid, and a protocol
// ceiling below TLS 1.3.
package tlsfind

import (
	"fmt"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Groups describes one group list as written in a file.
type Groups struct {
	File      string
	Line, Col int
	API       string // directive or key as written
	List      string // value as written, for the message
	// Normalized is the OpenSSL-style list handed to tlsgroups.Classify;
	// empty means List.
	Normalized    string
	ClassicalRule string
	RemovedRule   string // empty: removals are not reported
	Fix           string
}

// Check classifies the list and returns at most one finding.
func (g Groups) Check() []result.Result {
	list := g.Normalized
	if list == "" {
		list = g.List
	}
	res := tlsgroups.Classify(list)
	var rule, msg string
	switch res.Outcome {
	case tlsgroups.ClassicalOnly:
		rule = g.ClassicalRule
		extra := ""
		if res.DraftKyber {
			extra = " The draft Kyber group named in the list is a pre-standard group, not X25519MLKEM768."
		}
		msg = fmt.Sprintf("hybrid post-quantum key exchange omitted: %s %q names no ML-KEM hybrid group, so X25519MLKEM768 is not offered. "+
			"%s is classically secure but quantum-vulnerable (Shor); recorded traffic is exposed to harvest-now-decrypt-later.%s", g.API, g.List, res.Algorithm, extra)
	case tlsgroups.HybridOffered:
		r := Build(rules.RatingPQOn, g.File, g.Line, g.Col, g.API, res.Group, "", "", "")
		r.Verdict, r.Category = verdict.Acceptable, category.Acceptable
		return []result.Result{r}
	case tlsgroups.HybridRemoved:
		rule = g.RemovedRule
		msg = fmt.Sprintf("hybrid post-quantum key exchange disabled: %s %q removes %s. Recorded traffic is exposed to harvest-now-decrypt-later.", g.API, g.List, res.Group)
	}
	if rule == "" {
		return nil
	}
	return []result.Result{Build(rule, g.File, g.Line, g.Col, g.API, res.Algorithm, res.OID, msg, g.Fix)}
}

// MaxBelow13 reports a protocol setting that rules out TLS 1.3.
func MaxBelow13(rule, file string, line, col int, api, value, fix string) result.Result {
	msg := fmt.Sprintf("%s %q rules out TLS 1.3, and hybrid ML-KEM key exchange (X25519MLKEM768) is defined for TLS 1.3 only, "+
		"so every session uses a classical, quantum-vulnerable key exchange exposed to harvest-now-decrypt-later.", api, value)
	return Build(rule, file, line, col, api, "ECDHE", "", msg, fix)
}

// Build assembles a key-agreement finding for rule.
func Build(rule, file string, line, col int, api, algo, oid, msg, fix string) result.Result {
	r, _ := rules.ByID(rule)
	return result.Result{RuleID: rule, Finding: finding.Finding{
		File: file, Line: line, Column: col, Algorithm: algo, Primitive: "key-agree", API: api, OID: oid,
		Verdict: verdict.Broken, Category: category.HybridDisabled, Severity: r.Severity, Priority: r.Priority,
		Message: msg, Recommendation: fix,
	}}
}

// Below13 reports whether a TLS version name in any common spelling
// (TLSv1.2, TLSv1_2, tls1.2, VersionTLS12, 1.2) is below 1.3.
func Below13(v string) bool {
	switch normalize(v) {
	case "10", "11", "12", "ssl3":
		return true
	}
	return false
}

func normalize(v string) string {
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch {
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == 's' && i+2 < len(v) && (v[i:i+3] == "SSL" || v[i:i+3] == "ssl"):
			return "ssl3"
		}
	}
	return string(out)
}
