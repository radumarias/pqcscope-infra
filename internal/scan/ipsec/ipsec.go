// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package ipsec finds strongSwan (ipsec.conf, swanctl.conf) and libreswan
// configuration whose IKE key exchange is classical only, and connections
// pinned to IKEv1.
//
// A proposal is a dash-separated list of algorithms; proposals are comma
// separated. An IKE proposal list is reported only when every proposal names
// a recognised classical Diffie-Hellman group and none names an ML-KEM (or
// other post-quantum) key exchange. An additional key exchange (ke1_ ... ke7_)
// counts only by its algorithm: ke1_modp4096 is classical. ESP proposals are not reported: the IKE
// SA protects the CHILD_SA keys, so the IKE proposal is what matters.
package ipsec

import (
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Likely reports whether the contents are worth parsing.
func Likely(src []byte) bool {
	s := strings.ToLower(string(src))
	return strings.Contains(s, "ike=") || strings.Contains(s, "ike =") || strings.Contains(s, "proposals") ||
		strings.Contains(s, "keyexchange") || strings.Contains(s, "ikev2")
}

var (
	classicalKE = regexp.MustCompile("^(modp\\d+s?\\d*|ecp\\d+(bp)?|curve25519|x25519|curve448|x448|dh\\d+|ffdhe\\d+)$")
	pqKE        = regexp.MustCompile("(mlkem|kyber|frodo|bike|hqc)")
)

const ikeFix = "Add an ML-KEM additional key exchange to the IKE proposal (strongSwan 6.0+: for example aes256gcm16-prfsha384-x25519-ke1_mlkem768) and keep a classical group for interoperability. " +
	"Source: https://docs.strongswan.org/docs/latest/config/proposals.html"

const v1Fix = "Move the connection to IKEv2 (keyexchange=ikev2, ikev2=insist or version = 2) so ML-KEM additional key exchanges (RFC 9370) can be added. Source: https://www.rfc-editor.org/rfc/rfc9370"

// Analyze returns the findings for one IPsec configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	for _, l := range tlsfind.Lines(src, "#") {
		key, value, ok := tlsfind.KeyValue(l.Text, "= \t")
		if !ok {
			continue
		}
		k := strings.ToLower(key)
		v := strings.ToLower(value)
		switch {
		case k == "ike" || k == "proposals":
			if algo, bad := classicalOnly(v); bad {
				out = append(out, tlsfind.Build(rules.IPsecIKEClassical, path, l.N, l.Col, key, algo, "",
					"IKE key exchange is classical only: "+key+" \""+value+"\" names "+algo+" and no ML-KEM additional key exchange. "+
						"The IKE SA keys are classically secure but quantum-vulnerable (Shor); recorded tunnels are exposed to harvest-now-decrypt-later.", ikeFix))
			}
		case (k == "keyexchange" && v == "ikev1") || (k == "ikev2" && (v == "no" || v == "never")) || (k == "version" && v == "1"):
			out = append(out, tlsfind.Build(rules.IPsecIKEv1, path, l.N, l.Col, key, "IKEv1", "",
				key+"="+value+" selects IKEv1, which has no post-quantum key exchange: RFC 9370 additional key exchanges are IKEv2 only.", v1Fix))
		}
	}
	return out
}

// classicalOnly reports the first classical group when every proposal in
// list has one and no proposal has a post-quantum key exchange.
func classicalOnly(list string) (string, bool) {
	if tlsgroups.IsTemplate(list) || list == "" {
		return "", false
	}
	first := ""
	for _, prop := range strings.Split(list, ",") {
		prop = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(prop), "!"))
		if prop == "" || prop == "default" {
			return "", false
		}
		if pqKE.MatchString(prop) {
			return "", false
		}
		found := ""
		for _, alg := range strings.FieldsFunc(prop, func(r rune) bool { return r == '-' || r == ';' || r == '+' }) {
			if classicalKE.MatchString(alg) {
				found = alg
				break
			}
		}
		if found == "" {
			return "", false // no key exchange named: defaults apply
		}
		if first == "" {
			first = found
		}
	}
	return first, first != ""
}
