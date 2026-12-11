// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package apache finds Apache httpd mod_ssl configuration that leaves hybrid
// post-quantum key exchange out: SSLOpenSSLConfCmd Curves/Groups with only
// classical groups, and an SSLProtocol set without TLSv1.3.
//
// The parser is line based and does not follow Include, evaluate Define
// variables or <If> sections; values with a variable are skipped.
package apache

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
	return strings.Contains(s, "sslopensslconfcmd") || strings.Contains(s, "sslprotocol")
}

const groupFix = "Remove the SSLOpenSSLConfCmd Curves/Groups line to use the OpenSSL default group list (X25519MLKEM768 first on OpenSSL 3.5 or later), " +
	"or list the hybrid first, for example: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1. Source: " +
	"https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd"

const protoFix = "Enable TLS 1.3, for example: SSLProtocol -all +TLSv1.2 +TLSv1.3. Source: https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslprotocol"

var protocols = []string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}

// Analyze returns the findings for one Apache configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	for i, raw := range strings.Split(string(src), "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimLeft(line, " \t")
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		col := len(line) - len(trimmed) + 1
		toks := strings.Fields(trimmed)
		switch strings.ToLower(toks[0]) {
		case "sslopensslconfcmd":
			if len(toks) >= 3 {
				cmd := strings.ToLower(toks[1])
				if cmd == "curves" || cmd == "groups" {
					list := strings.Trim(strings.Join(toks[2:], " "), "\"'")
					if !tlsgroups.IsTemplate(list) {
						out = append(out, tlsfind.Groups{File: path, Line: i + 1, Col: col, API: "SSLOpenSSLConfCmd " + toks[1], List: list,
							ClassicalRule: rules.ApacheGroupsClassical, RemovedRule: rules.ApacheGroupsRemoved, Fix: groupFix}.Check()...)
					}
				}
			}
		case "sslprotocol":
			value := strings.Join(toks[1:], " ")
			if lacks13(toks[1:]) {
				out = append(out, tlsfind.MaxBelow13(rules.ApacheNoTLS13, path, i+1, col, "SSLProtocol", value, protoFix))
			}
		}
	}
	return out
}

// lacks13 evaluates an SSLProtocol argument list. It reports true only when
// every token is understood and the resulting set is non-empty without
// TLSv1.3.
func lacks13(args []string) bool {
	set := map[string]bool{}
	for _, a := range args {
		a = strings.Trim(a, "\"'")
		op := byte(0)
		if a != "" && (a[0] == '+' || a[0] == '-') {
			op, a = a[0], a[1:]
		}
		name := strings.ToLower(a)
		var names []string
		switch {
		case name == "all":
			names = protocols[1:] // SSLv3 is not part of "all" since 2.4.17
		case contains(protocols, name):
			names = []string{name}
		default:
			return false
		}
		for _, n := range names {
			set[n] = op != '-'
		}
	}
	any := false
	for _, v := range set {
		any = any || v
	}
	return any && !set["tlsv1.3"]
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
