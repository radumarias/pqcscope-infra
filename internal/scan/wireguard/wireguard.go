// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package wireguard finds WireGuard (wg-quick) configuration with peers that
// have no PresharedKey, and interface private keys committed in the file.
//
// WireGuard's Noise IK handshake is Curve25519 only; the optional
// PresharedKey is mixed into the key derivation and is the protocol's
// documented post-quantum mitigation (https://www.wireguard.com/protocol/).
// The private key value is never copied into a finding.
package wireguard

import (
	"encoding/base64"
	"strings"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/oid"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
)

// Likely reports whether the contents look like a WireGuard config.
func Likely(src []byte) bool {
	s := strings.ToLower(string(src))
	return strings.Contains(s, "[interface]") || (strings.Contains(s, "[peer]") && strings.Contains(s, "publickey"))
}

const pskFix = "Generate a per-peer PresharedKey (wg genpsk), set it on both ends, and distribute and rotate it out of band. " +
	"Source: https://www.wireguard.com/protocol/"

const keyFix = "Treat the key as compromised: generate a new key pair, remove the key from the repository and its history, and load it at deploy time " +
	"(for example PostUp = wg set %i private-key /etc/wireguard/private.key)."

// Analyze returns the findings for one WireGuard configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	section := ""
	peerLine, peerCol, peerHasPSK, peerHasKey := 0, 0, false, false
	flush := func() {
		if section == "peer" && peerHasKey && !peerHasPSK {
			out = append(out, tlsfind.Build(rules.WireGuardNoPSK, path, peerLine, peerCol, "[Peer]", "X25519", oid.X25519,
				"WireGuard peer without PresharedKey: the handshake uses only Curve25519 (X25519), which is classically secure but quantum-vulnerable (Shor); "+
					"recorded traffic is exposed to harvest-now-decrypt-later.", pskFix))
		}
	}
	for _, l := range tlsfind.Lines(src, "#") {
		if strings.HasPrefix(l.Text, "[") {
			flush()
			section = strings.ToLower(strings.Trim(l.Text, "[] "))
			peerLine, peerCol, peerHasPSK, peerHasKey = l.N, l.Col, false, false
			continue
		}
		key, value, ok := tlsfind.KeyValue(l.Text, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(key) {
		case "presharedkey":
			peerHasPSK = true
		case "publickey":
			peerHasKey = true
		case "privatekey":
			if section == "interface" && isKey(value) {
				r := tlsfind.Build(rules.WireGuardKeyCommitted, path, l.N, l.Col, "PrivateKey", "X25519", oid.X25519,
					"WireGuard private key committed (X25519). The key bytes are not included in this report.", keyFix)
				r.Category = category.HardcodedKey
				r.Primitive = "key-agree"
				out = append(out, r)
			}
		}
	}
	flush()
	return out
}

// isKey reports whether v is a literal 32-byte base64 key.
func isKey(v string) bool {
	if len(v) != 44 {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(v)
	return err == nil && len(b) == 32
}
