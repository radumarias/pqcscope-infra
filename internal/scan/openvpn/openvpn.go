// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package openvpn finds OpenVPN configuration that leaves hybrid
// post-quantum key exchange out of the TLS control channel: tls-groups or
// ecdh-curve with only classical groups, and tls-version-max below 1.3.
package openvpn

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
	return strings.Contains(s, "tls-groups") || strings.Contains(s, "ecdh-curve") || strings.Contains(s, "tls-version-max")
}

const groupFix = "Remove tls-groups/ecdh-curve to use the OpenSSL default group list (X25519MLKEM768 first with OpenSSL 3.5+), or list it first: tls-groups X25519MLKEM768:X25519:prime256v1. " +
	"Source: https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/"

const maxFix = "Remove tls-version-max or set it to 1.3. Source: https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/"

// Analyze returns the findings for one OpenVPN configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	for _, l := range tlsfind.Lines(src, "#;") {
		f := strings.Fields(l.Text)
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "tls-groups", "ecdh-curve":
			if !tlsgroups.IsTemplate(f[1]) {
				out = append(out, tlsfind.Groups{File: path, Line: l.N, Col: l.Col, API: f[0], List: f[1],
					ClassicalRule: rules.OpenVPNGroupsClassical, Fix: groupFix}.Check()...)
			}
		case "tls-version-max":
			if tlsfind.Below13(f[1]) {
				out = append(out, tlsfind.MaxBelow13(rules.OpenVPNMaxBelow13, path, l.N, l.Col, "tls-version-max", f[1], maxFix))
			}
		}
	}
	return out
}
