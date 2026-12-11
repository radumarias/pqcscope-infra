// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package nginx finds nginx configuration that switches off hybrid
// post-quantum key exchange through the ssl_ecdh_curve directive.
//
// nginx built against OpenSSL 3.5 or later offers X25519MLKEM768 by default.
// An explicit ssl_ecdh_curve list replaces the OpenSSL default group list, so
// a list with only classical groups turns the hybrid off (NGINX blog,
// https://blog.nginx.org/blog/pqc-nginx). The special value "auto" keeps the
// library list and is not reported.
//
// The parser is a small tokenizer for nginx's directive syntax. It does not
// follow include directives, evaluate variables, or expand templates; a value
// that contains a variable or template placeholder is skipped.
package nginx

import (
	"fmt"
	"strings"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

const directive = "ssl_ecdh_curve"

// Likely reports whether the contents are worth parsing.
func Likely(src []byte) bool {
	return strings.Contains(strings.ToLower(string(src)), directive)
}

// maxArgs bounds the tokens kept per directive so a hostile file cannot make
// one statement grow without limit.
const maxArgs = 64

type statement struct {
	name       string
	args       []string
	line, col  int
	terminator byte // ';', '{', '}' or 0 at end of input
}

// parse yields the statements of an nginx configuration. It is a single linear
// pass with no recursion.
func parse(src []byte, emit func(statement)) {
	var (
		cur     statement
		tok     []byte
		haveTok bool
		tokLine int
		tokCol  int
		line    = 1
		col     = 0
	)
	flushTok := func() {
		if !haveTok {
			return
		}
		t := string(tok)
		if cur.name == "" {
			cur.name, cur.line, cur.col = t, tokLine, tokCol
		} else if len(cur.args) < maxArgs {
			cur.args = append(cur.args, t)
		}
		tok, haveTok = tok[:0], false
	}
	start := func() {
		if !haveTok {
			haveTok, tokLine, tokCol = true, line, col
		}
	}
	end := func(term byte) {
		flushTok()
		if cur.name != "" {
			cur.terminator = term
			emit(cur)
		}
		if term == '}' {
			// A closing brace is reported as its own statement so callers
			// can track block nesting (probe-target extraction).
			emit(statement{name: "}", line: line, col: col, terminator: '}'})
		}
		cur = statement{}
	}
	n := len(src)
	for i := 0; i < n; i++ {
		c := src[i]
		col++
		switch {
		case c == '\n':
			flushTok()
			line++
			col = 0
		case c == ' ' || c == '\t' || c == '\r':
			flushTok()
		case c == '#' && !haveTok:
			for i+1 < n && src[i+1] != '\n' {
				i++
			}
		case c == ';':
			end(';')
		case c == '{' || c == '}':
			end(c)
		case c == '"' || c == '\'':
			start()
			q := c
			for i+1 < n {
				i++
				d := src[i]
				if d == '\n' {
					line++
					col = 0
				} else {
					col++
				}
				if d == '\\' && i+1 < n {
					i++
					col++
					tok = append(tok, src[i])
					continue
				}
				if d == q {
					break
				}
				tok = append(tok, d)
			}
		case c == '$' && i+1 < n && src[i+1] == '{':
			// ${name}: the braces belong to the variable, not to a block.
			start()
			for i < n && src[i] != '}' && src[i] != '\n' {
				tok = append(tok, src[i])
				i++
				col++
			}
			if i < n && src[i] == '}' {
				tok = append(tok, '}')
			} else {
				i-- // stopped at a newline or end of input: reprocess it
				col--
			}
		default:
			start()
			tok = append(tok, c)
		}
	}
	end(0)
}

// Analyze returns the findings for one nginx configuration file. path is
// stored in Finding.File unchanged.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	parse(src, func(s statement) {
		if s.name != directive || s.terminator != ';' || len(s.args) != 1 {
			return
		}
		list := s.args[0]
		res := tlsgroups.Classify(list)
		var rule string
		switch res.Outcome {
		case tlsgroups.ClassicalOnly:
			rule = rules.NginxClassicalOnly
		case tlsgroups.HybridRemoved:
			rule = rules.NginxHybridRemoved
		case tlsgroups.HybridOffered:
			out = append(out, result.Result{RuleID: rules.RatingPQOn, Finding: finding.Finding{
				File: path, Line: s.line, Column: s.col, Algorithm: res.Group, Primitive: "key-agree", API: directive,
				Verdict: verdict.Acceptable, Category: category.Acceptable,
			}})
			return
		default:
			return
		}
		r, _ := rules.ByID(rule)
		out = append(out, result.Result{
			RuleID: rule,
			Finding: finding.Finding{
				File:           path,
				Line:           s.line,
				Column:         s.col,
				Algorithm:      res.Algorithm,
				Primitive:      "key-agree",
				API:            directive,
				OID:            res.OID,
				Verdict:        verdict.Broken,
				Category:       category.HybridDisabled,
				Severity:       r.Severity,
				Priority:       r.Priority,
				Message:        message(rule, list, res),
				Recommendation: recommendation(),
			},
		})
	})
	return out
}

func message(rule, list string, res tlsgroups.Result) string {
	if rule == rules.NginxHybridRemoved {
		return fmt.Sprintf("hybrid post-quantum key exchange disabled: ssl_ecdh_curve %q removes %s. "+
			"Recorded traffic is exposed to harvest-now-decrypt-later.", list, res.Group)
	}
	extra := ""
	if res.DraftKyber {
		extra = " The draft Kyber group named in the list is a pre-standard group, not X25519MLKEM768."
	}
	return fmt.Sprintf("hybrid post-quantum key exchange omitted: ssl_ecdh_curve %q replaces the OpenSSL default group list and names no ML-KEM hybrid group, "+
		"so X25519MLKEM768 is not offered. %s is classically secure but quantum-vulnerable (Shor); recorded traffic is exposed to harvest-now-decrypt-later.%s",
		list, res.Algorithm, extra)
}

func recommendation() string {
	return "Remove ssl_ecdh_curve to use the OpenSSL default group list, which starts with X25519MLKEM768 on OpenSSL 3.5 or later, " +
		"or put the hybrid first, for example: ssl_ecdh_curve ?X25519MLKEM768/X25519:secp384r1:prime256v1; (OpenSSL 3.5 syntax; do not use it on older OpenSSL). " +
		"Source: https://blog.nginx.org/blog/pqc-nginx"
}
