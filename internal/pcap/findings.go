// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package pcap

import (
	"fmt"
	"strings"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
)

const (
	tlsServerFix = "Enable X25519MLKEM768 on the server: OpenSSL 3.5+, BoringSSL, Go 1.24+ or another stack with ML-KEM hybrids, and no classical-only group list. See the config rules for nginx, HAProxy, Apache and the other servers."
	tlsClientFix = "The client offered no ML-KEM hybrid group: upgrade the client's TLS library (OpenSSL 3.5+, Go 1.24+, current browsers) or remove its classical-only group list."
	sshFix       = "Offer mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 on both ends and do not override KexAlgorithms with a classical-only list. Source: https://www.openssh.com/txt/release-10.0"
)

// Analyze returns findings and rating pseudo-results for one capture file.
func Analyze(file string, data []byte) []result.Result {
	hs, err := Read(data)
	if err != nil {
		return nil
	}
	var out []result.Result
	for _, h := range hs {
		where := fmt.Sprintf("%s -> %s", h.Client, h.Server)
		if h.SNI != "" {
			where += " (SNI " + h.SNI + ")"
		}
		switch h.Protocol {
		case "tls":
			if h.Version == "" {
				continue // no server reply captured
			}
			api := "pcap tls " + where
			if h.Hybrid {
				out = append(out, rating(file, api, h.Group))
				continue
			}
			group := h.Group
			if group == "" {
				group = "RSA key transport or an unseen key exchange"
			}
			msg := fmt.Sprintf("captured %s handshake %s negotiated %s, a classical, quantum-vulnerable key exchange; the recorded session is exposed to harvest-now-decrypt-later.", h.Version, where, group)
			fix := tlsClientFix
			if h.ClientOffered {
				msg += " The client offered an ML-KEM hybrid (" + strings.Join(pq(h.ClientGroups, PQGroup), ", ") + "), so the server chose the classical group."
				fix = tlsServerFix
			} else {
				msg += " The client offered no ML-KEM hybrid group."
			}
			out = append(out, tlsfind.Build(rules.PcapTLSClassical, file, 0, 0, api, algoName(h.Group), "", msg, fix))
		case "ssh":
			if h.Kex == "" {
				continue
			}
			api := "pcap ssh " + where
			if h.Hybrid {
				out = append(out, rating(file, api, h.Kex))
				continue
			}
			msg := fmt.Sprintf("captured SSH handshake %s negotiated %s, a classical, quantum-vulnerable key exchange; the recorded session is exposed to harvest-now-decrypt-later.", where, h.Kex)
			if c := pq(h.ClientKex, PQKex); len(c) > 0 {
				msg += " The client offered " + strings.Join(c, ", ") + "; the server lists none of them."
			} else if s := pq(h.ServerKex, PQKex); len(s) > 0 {
				msg += " The server offers " + strings.Join(s, ", ") + "; the client did not."
			}
			out = append(out, tlsfind.Build(rules.PcapSSHClassical, file, 0, 0, api, h.Kex, "", msg, sshFix))
		}
	}
	return out
}

func pq(list []string, is func(string) bool) []string {
	var out []string
	for _, s := range list {
		if is(s) {
			out = append(out, s)
		}
	}
	return out
}

func algoName(g string) string {
	switch g {
	case "x25519":
		return "X25519"
	case "secp256r1":
		return "P-256"
	case "secp384r1":
		return "P-384"
	case "secp521r1":
		return "P-521"
	case "":
		return "RSA"
	}
	return g
}

func rating(file, api, group string) result.Result {
	r := tlsfind.Build(rules.RatingPQOn, file, 0, 0, api, group, "", "", "")
	r.Verdict, r.Category = verdict.Acceptable, category.Acceptable
	return r
}
