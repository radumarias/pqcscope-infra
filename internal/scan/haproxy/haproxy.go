// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package haproxy finds HAProxy configuration that leaves hybrid
// post-quantum key exchange out: a classical-only curves list
// (ssl-default-bind-curves, ssl-default-server-curves, or the curves keyword
// on bind/server lines) and a protocol ceiling below TLS 1.3 (ssl-max-ver,
// no-tlsv13, force-tlsv1x).
//
// The parser is line based. It strips comments, does not follow includes or
// expand environment variables; a value with a variable is skipped.
package haproxy

import (
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Likely reports whether the contents are worth parsing.
func Likely(src []byte) bool {
	s := strings.ToLower(string(src))
	return strings.Contains(s, "curves") || strings.Contains(s, "ssl-max-ver") ||
		strings.Contains(s, "no-tlsv13") || strings.Contains(s, "force-tlsv1")
}

const curveFix = "Remove the curves setting to use the OpenSSL default group list (X25519MLKEM768 first on OpenSSL 3.5 or later), " +
	"or list the hybrid first, for example: ssl-default-bind-curves X25519MLKEM768:X25519:P-256. Source: " +
	"https://docs.haproxy.org/3.2/configuration.html#3.1-ssl-default-bind-curves"

const maxFix = "Remove ssl-max-ver/no-tlsv13/force-tlsv1x or set ssl-max-ver TLSv1.3, so hybrid key exchange can be negotiated. Source: " +
	"https://docs.haproxy.org/3.2/configuration.html#5.1-ssl-max-ver"

var lineKeywords = map[string]bool{
	"bind": true, "server": true, "default-server": true,
	"ssl-default-bind-options": true, "ssl-default-server-options": true,
}

// Analyze returns the findings for one HAProxy configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	for i, raw := range strings.Split(string(src), "\n") {
		line := stripComment(strings.TrimRight(raw, "\r"))
		toks, cols := fields(line)
		if len(toks) == 0 {
			continue
		}
		kw := strings.ToLower(toks[0])
		switch {
		case kw == "ssl-default-bind-curves" || kw == "ssl-default-server-curves":
			if len(toks) > 1 {
				out = append(out, curves(path, i+1, cols[1], kw, toks[1])...)
			}
		case lineKeywords[kw]:
			for j := 1; j < len(toks); j++ {
				t := strings.ToLower(toks[j])
				switch {
				case t == "curves" && j+1 < len(toks):
					out = append(out, curves(path, i+1, cols[j], kw+" curves", toks[j+1])...)
					j++
				case t == "ssl-max-ver" && j+1 < len(toks):
					if tlsfind.Below13(toks[j+1]) {
						out = append(out, tlsfind.MaxBelow13(rules.HAProxyMaxBelow13, path, i+1, cols[j], kw+" ssl-max-ver", toks[j+1], maxFix))
					}
					j++
				case t == "no-tlsv13" || t == "force-tlsv10" || t == "force-tlsv11" || t == "force-tlsv12" || t == "force-sslv3":
					out = append(out, tlsfind.MaxBelow13(rules.HAProxyMaxBelow13, path, i+1, cols[j], kw, toks[j], maxFix))
				}
			}
		}
	}
	return out
}

func curves(path string, line, col int, api, list string) []result.Result {
	if tlsgroups.IsTemplate(list) {
		return nil
	}
	return tlsfind.Groups{File: path, Line: line, Col: col, API: api, List: list,
		ClassicalRule: rules.HAProxyCurvesClassical, RemovedRule: rules.HAProxyCurvesRemoved, Fix: curveFix}.Check()
}

// stripComment drops a '#' comment that is not inside quotes or escaped.
func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\':
			i++
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '#':
			return s[:i]
		}
	}
	return s
}

// fields splits on blanks and returns each token with its 1-based column.
// Quotes around a token are removed.
func fields(s string) ([]string, []int) {
	var toks []string
	var cols []int
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		toks = append(toks, strings.Trim(s[start:i], "\"'"))
		cols = append(cols, start+1)
	}
	return toks, cols
}
