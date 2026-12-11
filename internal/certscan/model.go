// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"time"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

// Kind is the type of an inventory item. Certificates, public keys, private
// keys and CRLs are always reported as distinct kinds.
type Kind string

// Item kinds.
const (
	KindCertificate Kind = "certificate"
	KindPublicKey   Kind = "public-key"
	KindPrivateKey  Kind = "private-key"
	KindCRL         Kind = "crl"
)

// Algorithm families used by the rules.
const (
	familyRSA     = "rsa"
	familyECDSA   = "ecdsa"
	familyEdDSA   = "eddsa"
	familyECDH    = "ecdh" // X25519, X448
	familyDSA     = "dsa"
	familyMLDSA   = "ml-dsa"
	familyMLKEM   = "ml-kem"
	familyOther   = "other"
	familyUnknown = "unknown"
)

// Item is one piece of certificate or key material found in the scan.
// It never holds key bytes.
type Item struct {
	Kind      Kind
	Path      string // relative to the scan root, forward slashes
	Line      int    // 1-based line of the PEM BEGIN line; 0 for DER files
	Format    string // pem, der, or openssh
	Algorithm string // RSA, P-256, Ed25519, ML-DSA-65, ... ("unknown" if not determinable)
	Family    string // rsa, ecdsa, eddsa, ecdh, dsa, ml-dsa, ml-kem, other, unknown
	KeyBits   int    // RSA modulus size, or curve size for EC; 0 if unknown
	Curve     string // P-256, P-384, ... for ECDSA
	OID       string // dotted OID for the algorithm or curve, if known

	Subject   string    // certificates only
	Issuer    string    // certificates and CRLs
	NotBefore time.Time // certificates only
	NotAfter  time.Time // certificates only (CRLs: zero)

	IsCA       bool   // certificates: a CA certificate (see rules.md)
	SelfSigned bool   // certificates: subject equals issuer and the signature checks out
	SigAlg     string // certificates and CRLs: signature algorithm name
	Encrypted  bool   // private keys: passphrase protected, as far as the encoding shows

	// Certificate identity and structure, used by the CBOM writer. None of it
	// is key material.
	SigAlgOID        string // certificates: dotted OID of the signature algorithm, "" if unreadable
	Serial           string // certificates: serial number in hex
	Fingerprint      string // certificates: SHA-256 of the DER encoding, lower-case hex
	BasicConstraints string // certificates: "CA:TRUE" or "CA:FALSE" when the extension is present, else ""
}

// Result is one finding plus the id of the rule that raised it. It is the same
// type the nginx and sshd detectors return, so certificate findings flow
// through the shared severity gate and report writers unchanged.
type Result = result.Result

// Skip records material that was seen but not assessed, so nothing is dropped
// silently.
type Skip struct {
	Path   string
	Line   int
	Reason string
}

// Report is the outcome of a scan.
type Report struct {
	Items        []Item
	Results      []Result
	Skipped      []Skip
	FilesScanned int
}

// Counts returns the number of items of each kind.
func (r Report) Counts() map[Kind]int {
	c := map[Kind]int{}
	for _, it := range r.Items {
		c[it.Kind]++
	}
	return c
}

// KeyLabel is a short label for the item's key, for example "ECDSA P-256" or
// "RSA-2048".
func (it Item) KeyLabel() string { return describe(it) }
