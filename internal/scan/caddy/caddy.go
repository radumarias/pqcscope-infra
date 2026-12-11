// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package caddy finds Caddy configuration that leaves hybrid post-quantum key
// exchange out: a tls block's curves subdirective (or a JSON connection
// policy's curves array) with only classical curves, and a protocols maximum
// (protocol_max) below TLS 1.3.
//
// Caddy is built with Go, which offers X25519MLKEM768 by default from Go
// 1.24 (Caddy 2.10); an explicit curves list replaces that default.
package caddy

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Likely reports whether the contents are worth parsing.
func Likely(src []byte) bool {
	s := strings.ToLower(string(src))
	return strings.Contains(s, "curves") || strings.Contains(s, "protocol")
}

const curveFix = "Remove the curves setting to use Go's default list (X25519MLKEM768 first from Go 1.24 / Caddy 2.10), or put x25519mlkem768 first. " +
	"Source: https://caddyserver.com/docs/caddyfile/directives/tls"

const maxFix = "Drop the protocols maximum (it defaults to tls1.3) or set it to tls1.3. Source: https://caddyserver.com/docs/caddyfile/directives/tls"

// Analyze returns the findings for a Caddyfile or, when the file starts
// with '{' and has a .json name, a JSON config.
func Analyze(path string, src []byte) []result.Result {
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		return analyzeJSON(path, src)
	}
	var out []result.Result
	var stack []string
	for i, raw := range strings.Split(string(src), "\n") {
		line := strings.TrimRight(raw, "\r")
		if j := strings.Index(line, "#"); j >= 0 && (j == 0 || line[j-1] == ' ' || line[j-1] == '\t') {
			line = line[:j]
		}
		trimmed := strings.TrimLeft(line, " \t")
		col := len(line) - len(trimmed) + 1
		toks := strings.Fields(trimmed)
		if len(toks) == 0 {
			continue
		}
		inTLS := len(stack) > 0 && stack[len(stack)-1] == "tls"
		switch {
		case inTLS && toks[0] == "curves" && len(toks) > 1:
			out = append(out, curves(path, i+1, col, "tls curves", strings.Join(toks[1:], " "), toks[1:])...)
		case inTLS && toks[0] == "protocols" && len(toks) > 2:
			if tlsfind.Below13(toks[2]) {
				out = append(out, tlsfind.MaxBelow13(rules.CaddyMaxBelow13, path, i+1, col, "tls protocols", strings.Join(toks[1:], " "), maxFix))
			}
		}
		for _, t := range toks {
			if t == "}" && len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
		if toks[len(toks)-1] == "{" {
			stack = append(stack, toks[0])
		}
	}
	return out
}

func curves(path string, line, col int, api, shown string, names []string) []result.Result {
	if tlsgroups.IsTemplate(shown) {
		return nil
	}
	return tlsfind.Groups{File: path, Line: line, Col: col, API: api, List: shown, Normalized: strings.Join(names, ":"),
		ClassicalRule: rules.CaddyCurvesClassical, Fix: curveFix}.Check()
}

func analyzeJSON(path string, src []byte) []result.Result {
	if !bytes.Contains(src, []byte("tls_connection_policies")) {
		return nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil
	}
	var out []result.Result
	walk(&doc, func(k, v *yaml.Node) {
		switch k.Value {
		case "curves":
			if v.Kind == yaml.SequenceNode {
				var names []string
				for _, n := range v.Content {
					names = append(names, n.Value)
				}
				out = append(out, curves(path, k.Line, k.Column, "curves", strings.Join(names, " "), names)...)
			}
		case "protocol_max":
			if tlsfind.Below13(v.Value) {
				out = append(out, tlsfind.MaxBelow13(rules.CaddyMaxBelow13, path, k.Line, k.Column, "protocol_max", v.Value, maxFix))
			}
		}
	})
	return out
}

// walk calls fn for every mapping pair, iteratively.
func walk(root *yaml.Node, fn func(k, v *yaml.Node)) {
	stack := []*yaml.Node{root}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				fn(n.Content[i], n.Content[i+1])
			}
		}
		stack = append(stack, n.Content...)
	}
}
