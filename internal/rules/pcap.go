// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

// Offline pcap rules (I4).
const (
	PcapTLSClassical = "pcap-tls-classical-key-exchange"
	PcapSSHClassical = "pcap-ssh-classical-key-exchange"
)

const (
	srcTLSGroupsIANA = "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8"
	srcRFC8446       = "https://www.rfc-editor.org/rfc/rfc8446"
	srcRFC4253       = "https://www.rfc-editor.org/rfc/rfc4253#section-7.1"
)

func init() {
	all = append(all,
		Rule{ID: PcapTLSClassical, Surface: "pcap", Severity: "high", Priority: "hndl",
			Title: "Captured TLS handshake negotiated a classical key exchange",
			Description: "A TLS handshake in a packet capture negotiated a classical group (X25519, P-256, ...) or TLS 1.2 or lower, so the recorded session is exposed to " +
				"harvest-now-decrypt-later. The message says whether the client offered an ML-KEM hybrid, which places the fix on the server or the client.",
			Sources: []string{srcRFC8446, srcTLSGroupsIANA, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: PcapSSHClassical, Surface: "pcap", Severity: "high", Priority: "hndl",
			Title: "Captured SSH handshake negotiated a classical key exchange",
			Description: "The key exchange an SSH connection in a packet capture negotiates (the first client algorithm the server also lists) is classical, " +
				"not mlkem768x25519-sha256 or sntrup761x25519-sha512. The recorded session is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcRFC4253, srcSSH100, srcSSH99, srcNISTIR8547}},
	)
}
