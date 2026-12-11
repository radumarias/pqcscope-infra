// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package pcap

// Streams analyses the two byte streams of one connection (client to server
// and server to client). The live probe (I1) uses it on the bytes it
// recorded from its own handshakes.
func Streams(cs, ss []byte) (Handshake, bool) { return analyze(cs, ss) }

// KexInit returns the kex_algorithms list from the first SSH_MSG_KEXINIT in
// one direction of an SSH connection (after the identification line).
func KexInit(b []byte) []string { return kexinit(b) }
