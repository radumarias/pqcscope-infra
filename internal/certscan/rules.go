// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/rules"
)

// Rule describes one detection rule. It is the shared rules.Rule; every
// certificate rule has Surface "certificates".
type Rule = rules.Rule

// Rule ids.
const (
	RuleP256CA      = "cert-ecdsa-p256-ca"
	RuleNIST2035    = "cert-not-after-2035"
	RuleNIST2030    = "cert-not-after-2030"
	RuleQVLeaf      = "cert-quantum-vulnerable-leaf"
	RuleQVCA        = "cert-quantum-vulnerable-ca"
	RuleQVPublicKey = "key-quantum-vulnerable-public"
	RuleWeakRSA     = "key-rsa-below-2048"
	RulePrivateKey  = "key-private-committed"
	RulePQCInfo     = "cert-pqc-present"
)

// Source URLs and labels cited by the rules.
const (
	SourceChrome = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
	SourceNIST   = "https://csrc.nist.gov/pubs/ir/8547/ipd"
	sourceNISTIR = "NIST IR 8547: RSA, ECDSA and EdDSA deprecated after 2030 and disallowed after 2035"
)

// ChromeP256Note is the note attached to every ECDSA P-256 CA finding. The
// wording follows the Chrome Security Team post of 3 Dec 2026: "As of March 15,
// 2027, Chrome intends to stop trusting Certification Authority (CA) keys using
// ECDSA P-256 (secp256r1)." It states an intent, so the note does too.
const ChromeP256Note = "Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15"

var (
	// notAfterAfter2030 is the first instant that counts as "after 2030".
	notAfterAfter2030 = time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	// notAfterAfter2035 is the first instant that counts as "after 2035".
	notAfterAfter2035 = time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
)

var allRules = []Rule{
	{
		ID:    RuleP256CA,
		Title: "ECDSA P-256 CA certificate",
		Description: "A CA certificate whose key is ECDSA P-256. " + ChromeP256Note + ". P-256 is classically secure, with no confirmed classical break, " +
			"but quantum-vulnerable. Self-signed (root) CAs are critical; other CA certificates are high.",
		Severity: "critical",
		Priority: "ecdsa-p256",
		Sources:  []string{SourceChrome, sourceNISTIR},
	},
	{
		ID:          RuleNIST2035,
		Title:       "RSA, ECDSA or EdDSA certificate valid past 2035",
		Description: "The certificate's not-after date is after 2035, when NIST IR 8547 disallows RSA, ECDSA and EdDSA. The algorithms are classically secure but quantum-vulnerable.",
		Severity:    "high",
		Priority:    "signatures",
		Sources:     []string{SourceNIST, sourceNISTIR},
	},
	{
		ID:          RuleNIST2030,
		Title:       "RSA, ECDSA or EdDSA certificate valid past 2030",
		Description: "The certificate's not-after date is after 2030, when NIST IR 8547 deprecates RSA, ECDSA and EdDSA. The algorithms are classically secure but quantum-vulnerable.",
		Severity:    "medium",
		Priority:    "signatures",
		Sources:     []string{SourceNIST, sourceNISTIR},
	},
	{
		ID:          RuleQVLeaf,
		Title:       "Leaf certificate uses a quantum-vulnerable key",
		Description: "A non-CA certificate with an RSA, ECDSA or EdDSA key. The key is classically secure but quantum-vulnerable (Shor). Chrome encourages moving server keys off ECDSA P-256.",
		Severity:    "medium",
		Priority:    "signatures",
		Sources:     []string{SourceNIST, SourceChrome, sourceNISTIR},
	},
	{
		ID:          RuleQVCA,
		Title:       "CA certificate uses a quantum-vulnerable key (not P-256)",
		Description: "A CA certificate with an RSA, ECDSA (other than P-256) or EdDSA key. The key is classically secure but quantum-vulnerable (Shor).",
		Severity:    "medium",
		Priority:    "signatures",
		Sources:     []string{SourceNIST, sourceNISTIR},
	},
	{
		ID:          RuleQVPublicKey,
		Title:       "Public key is quantum-vulnerable",
		Description: "A committed RSA, ECDSA or EdDSA public key. It is classically secure but quantum-vulnerable (Shor).",
		Severity:    "low",
		Priority:    "inventory",
		Sources:     []string{SourceNIST, sourceNISTIR},
	},
	{
		ID:          RuleWeakRSA,
		Title:       "RSA key shorter than 2048 bits",
		Description: "An RSA key below 2048 bits is classically weak, before any quantum concern.",
		Severity:    "high",
		Priority:    "signatures",
		Sources:     []string{SourceNIST},
	},
	{
		ID:          RulePrivateKey,
		Title:       "Private key committed to the repository",
		Description: "A private key is stored in the scanned tree. Anyone with read access has it, and it cannot be un-leaked by deleting the file. The key bytes are never written to a report.",
		Severity:    "high",
		Priority:    "hardcoded-key",
	},
	{
		ID:          RulePQCInfo,
		Title:       "Post-quantum certificate or key present",
		Description: "An ML-DSA or ML-KEM certificate or key. Recorded for the inventory; no migration is needed for the algorithm itself.",
		Severity:    "info",
		Priority:    "inventory",
		Sources:     []string{"https://csrc.nist.gov/pubs/fips/204/final"},
	},
}

func init() {
	for i := range allRules {
		allRules[i].Surface = "certificates"
	}
}

// Rules returns the rule catalogue sorted by id.
func Rules() []Rule {
	out := append([]Rule(nil), allRules...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func ruleByID(id string) Rule {
	for _, r := range allRules {
		if r.ID == id {
			return r
		}
	}
	panic("certscan: unknown rule " + id)
}

func isClassical(family string) bool {
	switch family {
	case familyRSA, familyECDSA, familyEdDSA, familyECDH, familyDSA:
		return true
	}
	return false
}

// Evaluate applies the rules to one item. It is pure: the same item always
// gives the same results.
func Evaluate(it Item) []Result {
	var out []Result
	add := func(ruleID, sev string, v verdict.Verdict, c category.Category, msg, rec string) {
		r := ruleByID(ruleID)
		algo := it.Algorithm
		if algo == "" {
			algo = "unknown"
		}
		out = append(out, Result{
			RuleID: ruleID,
			Finding: finding.Finding{
				File:           it.Path,
				Line:           it.Line,
				Algorithm:      algo,
				Primitive:      "signature",
				API:            apiName(it),
				OID:            it.OID,
				Verdict:        v,
				Category:       c,
				Severity:       sev,
				Priority:       r.Priority,
				Message:        msg,
				Recommendation: rec,
			},
		})
	}

	desc := describe(it)

	switch it.Kind {
	case KindPrivateKey:
		msg := fmt.Sprintf("Private key committed (%s). The key bytes are not included in this report.", desc)
		if it.Encrypted {
			msg = fmt.Sprintf("Private key committed (%s, passphrase protected). The key bytes are not included in this report.", desc)
		}
		add(RulePrivateKey, "high", verdict.Broken, category.HardcodedKey, msg,
			"Treat the key as compromised: revoke or rotate it, remove it from the repository and its history, and load it from a secret store at deploy time.")
	case KindCertificate:
		evalCertificate(it, desc, add)
	case KindPublicKey:
		if isClassical(it.Family) {
			add(RuleQVPublicKey, "low", verdict.Broken, category.QuantumVulnerable,
				fmt.Sprintf("Public key (%s) is classically secure, quantum-vulnerable.", desc),
				"Inventory it and plan a move to ML-DSA (signatures) or ML-KEM (key establishment).")
		}
	}

	if it.Family == familyMLDSA || it.Family == familyMLKEM {
		if it.Kind == KindCertificate || it.Kind == KindPublicKey {
			add(RulePQCInfo, "info", verdict.Acceptable, category.Acceptable,
				fmt.Sprintf("%s uses %s, a NIST post-quantum algorithm.", kindLabel(it.Kind), it.Algorithm),
				"No algorithm migration needed.")
		}
	}

	if it.Family == familyRSA && it.KeyBits > 0 && it.KeyBits < 2048 && it.Kind != KindCRL {
		add(RuleWeakRSA, "high", verdict.Weak, category.ClassicalWeak,
			fmt.Sprintf("%s has a %d-bit RSA key, which is classically weak.", kindLabel(it.Kind), it.KeyBits),
			"Replace it with at least RSA-3072 as a bridge, and plan the move to ML-DSA.")
	}
	return out
}

func evalCertificate(it Item, desc string, add func(ruleID, sev string, v verdict.Verdict, c category.Category, msg, rec string)) {
	if !isClassical(it.Family) {
		return
	}
	qv := "classically secure, quantum-vulnerable"
	isP256 := it.Family == familyECDSA && it.Curve == "P-256"

	switch {
	case it.IsCA && isP256:
		sev := "high"
		role := "CA certificate"
		if it.SelfSigned {
			sev = "critical"
			role = "self-signed root CA certificate"
		}
		add(RuleP256CA, sev, verdict.Broken, category.QuantumVulnerable,
			fmt.Sprintf("ECDSA P-256 %s (subject %s). %s. P-256 is %s.", role, it.Subject, ChromeP256Note, qv),
			"Re-issue the CA under a different key type before 2027-03-15 and plan ML-DSA certificates. Source: "+SourceChrome)
	case it.IsCA:
		add(RuleQVCA, "medium", verdict.Broken, category.QuantumVulnerable,
			fmt.Sprintf("CA certificate (%s, subject %s) uses a key that is %s.", desc, it.Subject, qv),
			"Plan a CA migration path to ML-DSA; keep it crypto-agile.")
	default:
		extra := ""
		rec := "Plan a move to ML-DSA certificates and hybrid key exchange; keep issuance crypto-agile."
		if isP256 {
			extra = " Chrome encourages site operators to move server keys off ECDSA P-256."
			rec += " Source: " + SourceChrome
		}
		add(RuleQVLeaf, "medium", verdict.Broken, category.QuantumVulnerable,
			fmt.Sprintf("Leaf certificate (%s, subject %s) uses a key that is %s.%s", desc, it.Subject, qv, extra), rec)
	}

	if !it.NotAfter.IsZero() {
		switch {
		case !it.NotAfter.Before(notAfterAfter2035):
			add(RuleNIST2035, "high", verdict.Broken, category.QuantumVulnerable,
				fmt.Sprintf("Certificate valid until %s, after 2035 when NIST IR 8547 disallows %s. The algorithm is %s.", it.NotAfter.UTC().Format("2006-01-02"), it.Algorithm, qv),
				"Shorten the lifetime to end before 2031 and plan a post-quantum replacement. Source: "+SourceNIST)
		case !it.NotAfter.Before(notAfterAfter2030):
			add(RuleNIST2030, "medium", verdict.Broken, category.QuantumVulnerable,
				fmt.Sprintf("Certificate valid until %s, after 2030 when NIST IR 8547 deprecates %s. The algorithm is %s.", it.NotAfter.UTC().Format("2006-01-02"), it.Algorithm, qv),
				"Shorten the lifetime to end by 2030 or plan a post-quantum replacement. Source: "+SourceNIST)
		}
	}
}

func kindLabel(k Kind) string {
	switch k {
	case KindCertificate:
		return "Certificate"
	case KindPublicKey:
		return "Public key"
	case KindPrivateKey:
		return "Private key"
	case KindCRL:
		return "CRL"
	}
	return string(k)
}

func apiName(it Item) string {
	switch it.Kind {
	case KindCertificate:
		return "X.509 certificate"
	case KindPublicKey:
		return "public key"
	case KindPrivateKey:
		return "private key"
	case KindCRL:
		return "X.509 CRL"
	}
	return string(it.Kind)
}

// describe is a short human label for the key, for example "ECDSA P-256".
func describe(it Item) string {
	var b strings.Builder
	switch {
	case it.Family == familyECDSA && it.Curve != "":
		b.WriteString("ECDSA " + it.Curve)
	case it.Family == familyRSA && it.KeyBits > 0:
		fmt.Fprintf(&b, "RSA-%d", it.KeyBits)
	default:
		b.WriteString(it.Algorithm)
	}
	return b.String()
}
