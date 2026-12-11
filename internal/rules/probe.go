// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

// Live probe rules (I1). The probe runs only against confirmed or explicit
// targets.
const (
	ProbeTLSClassical    = "probe-tls-classical"
	ProbeTLSNotPreferred = "probe-tls-hybrid-not-preferred"
	ProbeSSHClassical    = "probe-ssh-kex-classical"
)

func init() {
	all = append(all,
		Rule{ID: ProbeTLSClassical, Surface: "probe", Severity: "high", Priority: "hndl",
			Title: "Live TLS endpoint cannot negotiate an ML-KEM hybrid",
			Description: "A handshake that offered only X25519MLKEM768 failed, and a handshake offering both hybrid and classical groups negotiated a classical group or TLS 1.2. " +
				"Every session with this endpoint is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcRFC8446, srcTLSGroupsIANA, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: ProbeTLSNotPreferred, Surface: "probe", Severity: "low", Priority: "hndl",
			Title: "Live TLS endpoint supports an ML-KEM hybrid but prefers a classical group",
			Description: "The endpoint completes a hybrid-only handshake, but when a client offers both it picks a classical group, so clients that send a classical key share " +
				"alongside the hybrid one (most of them) get a classical session.",
			Sources: []string{srcRFC8446, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: ProbeSSHClassical, Surface: "probe", Severity: "high", Priority: "hndl",
			Title:       "Live SSH server offers no post-quantum key exchange",
			Description: "The server's KEXINIT lists neither mlkem768x25519-sha256 nor sntrup761x25519-sha512, so every session is classical and exposed to harvest-now-decrypt-later.",
			Sources:     []string{srcRFC4253, srcSSH100, srcSSH99, srcNISTIR8547}},
	)
}
