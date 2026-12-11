// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package sshd finds OpenSSH server and client configuration that switches off
// hybrid post-quantum key exchange through the KexAlgorithms keyword.
//
// OpenSSH 9.0 made sntrup761x25519-sha512@openssh.com the default key
// exchange, 9.9 added mlkem768x25519-sha256 (and the plain name
// sntrup761x25519-sha512), and 10.0 made mlkem768x25519-sha256 the default:
//
//	https://www.openssh.com/txt/release-9.0
//	https://www.openssh.com/txt/release-9.9
//	https://www.openssh.com/txt/release-10.0
//
// An explicit KexAlgorithms list replaces those defaults. A list that starts
// with '+' (append) or '^' (place first) extends the defaults and is not
// reported. A list with '-' is reported only when it removes a hybrid.
package sshd

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/oid"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

const keyword = "kexalgorithms"

var hybridNames = []string{
	"mlkem768x25519-sha256",
	"sntrup761x25519-sha512",
	"sntrup761x25519-sha512@openssh.com",
}

// classical maps the classical key-exchange names OpenSSH documents to a
// display name. Names not in this table are never reported.
var classical = map[string]string{
	"curve25519-sha256":                    "X25519",
	"curve25519-sha256@libssh.org":         "X25519",
	"ecdh-sha2-nistp256":                   "P-256",
	"ecdh-sha2-nistp384":                   "P-384",
	"ecdh-sha2-nistp521":                   "P-521",
	"diffie-hellman-group1-sha1":           "diffie-hellman-group1-sha1",
	"diffie-hellman-group14-sha1":          "diffie-hellman-group14-sha1",
	"diffie-hellman-group14-sha256":        "diffie-hellman-group14-sha256",
	"diffie-hellman-group15-sha512":        "diffie-hellman-group15-sha512",
	"diffie-hellman-group16-sha512":        "diffie-hellman-group16-sha512",
	"diffie-hellman-group17-sha512":        "diffie-hellman-group17-sha512",
	"diffie-hellman-group18-sha512":        "diffie-hellman-group18-sha512",
	"diffie-hellman-group-exchange-sha1":   "diffie-hellman-group-exchange-sha1",
	"diffie-hellman-group-exchange-sha256": "diffie-hellman-group-exchange-sha256",
}

var classicalOIDName = map[string]string{
	"X25519": "X25519", "P-256": "P-256", "P-384": "P-384", "P-521": "P-521",
}

// Likely reports whether the contents are worth parsing.
func Likely(src []byte) bool {
	return strings.Contains(strings.ToLower(string(src)), keyword)
}

// Analyze returns the findings for one sshd_config or ssh_config style file.
func Analyze(file string, src []byte) []result.Result {
	var out []result.Result
	lineNo := 0
	for _, raw := range strings.Split(string(src), "\n") {
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || line[0] == '#' {
			continue
		}
		kw, rest, col := splitKeyword(raw, line)
		if !strings.EqualFold(kw, keyword) {
			continue
		}
		list := firstArg(rest)
		if list == "" || tlsgroups.IsTemplate(list) {
			continue
		}
		rule, algo, detail := classify(list)
		if rule == "" {
			if h := offeredHybrid(list); h != "" {
				out = append(out, result.Result{RuleID: rules.RatingPQOn, Finding: finding.Finding{
					File: file, Line: lineNo, Column: col, Algorithm: h, Primitive: "key-agree", API: "KexAlgorithms",
					Verdict: verdict.Acceptable, Category: category.Acceptable,
				}})
			}
			continue
		}
		r, _ := rules.ByID(rule)
		var dotted string
		if _, ok := classicalOIDName[algo]; ok {
			dotted, _ = oid.Lookup(algo)
		}
		out = append(out, result.Result{
			RuleID: rule,
			Finding: finding.Finding{
				File:           file,
				Line:           lineNo,
				Column:         col,
				Algorithm:      algo,
				Primitive:      "key-agree",
				API:            "KexAlgorithms",
				OID:            dotted,
				Verdict:        verdict.Broken,
				Category:       category.HybridDisabled,
				Severity:       r.Severity,
				Priority:       r.Priority,
				Message:        message(rule, list, algo, detail),
				Recommendation: recommendation(),
			},
		})
	}
	return out
}

// splitKeyword splits "Keyword value" or "Keyword=value". col is the 1-based
// column of the keyword in the raw line.
func splitKeyword(raw, trimmed string) (kw, rest string, col int) {
	col = strings.Index(raw, trimmed) + 1
	i := strings.IndexAny(trimmed, " \t=")
	if i < 0 {
		return trimmed, "", col
	}
	return trimmed[:i], strings.TrimLeft(trimmed[i:], " \t="), col
}

// firstArg returns the first argument, honouring double quotes. OpenSSH's
// KexAlgorithms takes one argument; anything after it is ignored.
func firstArg(rest string) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}
	if rest[0] == '"' {
		if j := strings.IndexByte(rest[1:], '"'); j >= 0 {
			return rest[1 : 1+j]
		}
		return ""
	}
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// Classify is classify for other detectors (the Ansible variable rules).
func Classify(list string) (rule, algo, detail string) { return classify(list) }

// classify returns the rule to raise, a representative algorithm and, for a
// removal, the removed hybrid name. An empty rule means stay silent.
func classify(list string) (rule, algo, detail string) {
	if strings.HasPrefix(list, "+") || strings.HasPrefix(list, "^") {
		return "", "", "" // extends the defaults; hybrid stays available
	}
	if strings.HasPrefix(list, "-") {
		for _, p := range strings.Split(list[1:], ",") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" && matchesAny(p, hybridNames) {
				return rules.SSHHybridRemoved, p, p
			}
		}
		return "", "", ""
	}
	first := ""
	for _, p := range strings.Split(list, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if matchesAny(p, hybridNames) {
			return "", "", "" // a hybrid is offered
		}
		name, ok := classicalMatch(p)
		if !ok {
			return "", "", "" // unrecognised name: do not guess
		}
		if first == "" {
			first = name
		}
	}
	if first == "" {
		return "", "", ""
	}
	return rules.SSHClassicalOnly, first, ""
}

// offeredHybrid returns the first hybrid name an explicit (not '-') list
// offers, or "".
func offeredHybrid(list string) string {
	if strings.HasPrefix(list, "-") {
		return ""
	}
	for _, p := range strings.Split(strings.TrimLeft(list, "+^"), ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" && matchesAny(p, hybridNames) {
			return p
		}
	}
	return ""
}

// matchesAny reports whether pattern (OpenSSH wildcards '*' and '?') names
// one of names.
func matchesAny(pattern string, names []string) bool {
	for _, n := range names {
		if ok, _ := path.Match(pattern, n); ok {
			return true
		}
	}
	return false
}

func classicalMatch(p string) (string, bool) {
	if name, ok := classical[p]; ok {
		return name, true
	}
	if strings.ContainsAny(p, "*?") {
		// A wildcard counts as classical only if it matches a documented
		// classical name; pick the first in a fixed order.
		for _, k := range sortedClassical() {
			if ok, _ := path.Match(p, k); ok {
				return classical[k], true
			}
		}
	}
	return "", false
}

func sortedClassical() []string {
	keys := make([]string, 0, len(classical))
	for k := range classical {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func message(rule, list, algo, removed string) string {
	if rule == rules.SSHHybridRemoved {
		return fmt.Sprintf("hybrid post-quantum key exchange disabled: KexAlgorithms %q removes %s from the OpenSSH defaults. "+
			"Recorded sessions are exposed to harvest-now-decrypt-later.", list, removed)
	}
	return fmt.Sprintf("hybrid post-quantum key exchange omitted: KexAlgorithms %q replaces the OpenSSH defaults and offers neither mlkem768x25519-sha256 nor sntrup761x25519-sha512. "+
		"%s; recorded sessions are exposed to harvest-now-decrypt-later.", list, vulnerable(algo))
}

func vulnerable(algo string) string {
	if _, ok := classicalOIDName[algo]; ok {
		return algo + " is classically secure but quantum-vulnerable (Shor)"
	}
	return algo + " is quantum-vulnerable (Shor)"
}

func recommendation() string {
	return "Remove KexAlgorithms to use the OpenSSH defaults (mlkem768x25519-sha256 is the default from OpenSSH 10.0 and available from 9.9), " +
		"or keep the list and put the hybrid first with a '^' prefix: KexAlgorithms ^mlkem768x25519-sha256. " +
		"Sources: https://www.openssh.com/txt/release-10.0 and https://www.openssh.com/txt/release-9.9"
}
