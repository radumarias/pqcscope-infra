// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2/hclsyntax"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/oid"
	"github.com/radumarias/pqcscope-common/verdict"
)

// Azure and Google rules (week 5). Only resources and attributes documented
// in the provider references are read; TLS policy resources whose
// post-quantum options are not documented yet (Application Gateway, Front
// Door, google_compute_ssl_policy) are left as research, see
// docs/terraform-azure-google-rules.md.
const (
	RuleAzureKVKeyQV        = "azurerm-key-vault-key-quantum-vulnerable"
	RuleAzureKVCertQV       = "azurerm-key-vault-certificate-key-quantum-vulnerable"
	RuleGoogleKMSKeyQV      = "google-kms-crypto-key-quantum-vulnerable"
	RuleGooglePrivateCAP256 = "google-privateca-ca-ecdsa-p256"
	RuleGooglePrivateCAQV   = "google-privateca-ca-key-quantum-vulnerable"
)

const (
	srcAzureKeys     = "https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys"
	srcTFAzureKVKey  = "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_key"
	srcTFAzureKVCert = "https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/key_vault_certificate"
	srcGoogleKMSAlgs = "https://cloud.google.com/kms/docs/algorithms"
	srcTFGoogleKMS   = "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/kms_crypto_key"
	srcTFPrivateCA   = "https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/privateca_certificate_authority"
)

func init() {
	allRules = append(allRules,
		Rule{ID: RuleAzureKVKeyQV, Surface: "terraform-azure", Severity: "medium", Priority: "signatures",
			Title: "Azure Key Vault key is RSA or EC (quantum-vulnerable)",
			Description: "azurerm_key_vault_key.key_type is RSA, RSA-HSM, EC or EC-HSM. The key is classically secure but quantum-vulnerable (Shor); " +
				"NIST IR 8547 deprecates it after 2030 and disallows it after 2035. Key Vault documents no post-quantum key type yet.",
			Sources: []string{srcAzureKeys, srcTFAzureKVKey, srcNISTIR8547}},
		Rule{ID: RuleAzureKVCertQV, Surface: "terraform-azure", Severity: "medium", Priority: "signatures",
			Title:       "Azure Key Vault certificate policy uses an RSA or EC key",
			Description: "azurerm_key_vault_certificate certificate_policy.key_properties.key_type is RSA or EC: the issued certificate is a quantum-vulnerable signature asset.",
			Sources:     []string{srcAzureKeys, srcTFAzureKVCert, srcNISTIR8547}},
		Rule{ID: RuleGoogleKMSKeyQV, Surface: "terraform-google", Severity: "medium", Priority: "signatures",
			Title: "Cloud KMS key uses an RSA or elliptic-curve algorithm",
			Description: "google_kms_crypto_key.version_template.algorithm is an RSA_* or EC_SIGN_* algorithm. The key is classically secure but quantum-vulnerable (Shor). " +
				"Cloud KMS lists post-quantum algorithms on its algorithms page; RSA_DECRYPT_* keys also protect data that can be harvested now.",
			Sources: []string{srcGoogleKMSAlgs, srcTFGoogleKMS, srcNISTIR8547}},
		Rule{ID: RuleGooglePrivateCAP256, Surface: "terraform-google", Severity: "critical", Priority: "ecdsa-p256",
			Title: "Certificate Authority Service CA uses an ECDSA P-256 key",
			Description: "google_privateca_certificate_authority.key_spec.algorithm is EC_P256_SHA256. Chrome intends to stop trusting CA keys that use ECDSA P-256 (secp256r1) as of 15 March 2027. " +
				"Critical for a self-signed root (type SELF_SIGNED, the default), high for a subordinate CA. P-256 is classically secure, not broken, but quantum-vulnerable.",
			Sources: []string{srcChromeP256, srcTFPrivateCA, srcNISTIR8547}},
		Rule{ID: RuleGooglePrivateCAQV, Surface: "terraform-google", Severity: "medium", Priority: "signatures",
			Title:       "Certificate Authority Service CA uses a quantum-vulnerable key",
			Description: "google_privateca_certificate_authority.key_spec.algorithm is an RSA or ECDSA algorithm other than P-256: every certificate it issues chains to a quantum-vulnerable signature.",
			Sources:     []string{srcTFPrivateCA, srcNISTIR8547}},
	)
}

func block(body *hclsyntax.Body, name string) *hclsyntax.Block {
	for _, b := range body.Blocks {
		if b.Type == name {
			return b
		}
	}
	return nil
}

// cloudResource handles the Azure and Google resources.
func (a *analyzer) cloudResource(f parsedFile, b *hclsyntax.Block) {
	switch b.Labels[0] {
	case "azurerm_key_vault_key":
		a.azureKey(f, b, b.Body, RuleAzureKVKeyQV, resName(b))
	case "azurerm_key_vault_certificate":
		if cp := block(b.Body, "certificate_policy"); cp != nil {
			if kp := block(cp.Body, "key_properties"); kp != nil {
				a.azureKey(f, b, kp.Body, RuleAzureKVCertQV, resName(b)+" certificate_policy.key_properties")
			}
		}
	case "google_kms_crypto_key":
		if vt := block(b.Body, "version_template"); vt != nil {
			a.googleKMS(f, b, vt.Body)
		}
	case "google_privateca_certificate_authority":
		if ks := block(b.Body, "key_spec"); ks != nil {
			a.privateCA(f, b, ks.Body)
		}
	}
}

const azureFix = "Azure Key Vault documents no post-quantum key type yet. Record the key for the 2030/2035 timeline, keep rotation short, and prefer EC P-384 or RSA 3072+ meanwhile. " +
	"Source: https://learn.microsoft.com/en-us/azure/key-vault/keys/about-keys"

func (a *analyzer) azureKey(f parsedFile, b *hclsyntax.Block, body *hclsyntax.Body, rule, who string) {
	kt := a.attr(body, "key_type")
	if kt.st == stUnresolved {
		a.notAssessed(f, kt.rng.Start.Line, "%s: key_type is not a literal or a resolvable variable default or local", who)
		return
	}
	s, ok := kt.str()
	if !ok {
		return
	}
	var algo, o string
	switch strings.ToUpper(s) {
	case "RSA", "RSA-HSM":
		algo, o = "RSA", oid.RSA
		if n, ok := a.attr(body, "key_size").integer(); ok {
			algo = fmt.Sprintf("RSA-%d", n)
		}
	case "EC", "EC-HSM":
		algo = "ECDSA"
		if c, ok := a.attr(body, "curve").str(); ok {
			algo = "ECDSA " + c
			o, _ = oid.Lookup(c)
		}
	default:
		return // oct / oct-HSM: symmetric
	}
	line, col := kt.rng.Start.Line, kt.rng.Start.Column
	a.add(f, line, col, rule, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", who+" key_type", o,
		fmt.Sprintf("%s uses key_type %s (%s). The key is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, s, algo),
		azureFix)
}

const kmsFix = "Plan a move to a post-quantum Cloud KMS algorithm (ML-DSA or SLH-DSA for signing, ML-KEM for key encapsulation) where your region and clients support it. " +
	"Source: https://cloud.google.com/kms/docs/algorithms"

// kmsAlgorithm maps a Cloud KMS algorithm name to a display name and OID.
// ok is false for symmetric, MAC and post-quantum algorithms.
func kmsAlgorithm(s string) (algo, o, primitive string, ok bool) {
	u := strings.ToUpper(s)
	switch {
	case strings.HasPrefix(u, "RSA_"):
		primitive = "signature"
		if strings.HasPrefix(u, "RSA_DECRYPT_") {
			primitive = "pke"
		}
		for _, p := range strings.Split(u, "_") {
			if n, err := strconv.Atoi(p); err == nil && n >= 1024 {
				return fmt.Sprintf("RSA-%d", n), oid.RSA, primitive, true
			}
		}
		return "RSA", oid.RSA, primitive, true
	case strings.HasPrefix(u, "EC_SIGN_"):
		switch {
		case strings.Contains(u, "P256"):
			o, _ = oid.Lookup("P-256")
			return "ECDSA P-256", o, "signature", true
		case strings.Contains(u, "P384"):
			o, _ = oid.Lookup("P-384")
			return "ECDSA P-384", o, "signature", true
		case strings.Contains(u, "SECP256K1"):
			return "ECDSA secp256k1", "", "signature", true
		case strings.Contains(u, "ED25519"):
			return "Ed25519", oid.Ed25519, "signature", true
		}
		return "ECDSA", "", "signature", true
	}
	return "", "", "", false
}

func (a *analyzer) googleKMS(f parsedFile, b *hclsyntax.Block, body *hclsyntax.Body) {
	al := a.attr(body, "algorithm")
	who := resName(b)
	if al.st == stUnresolved {
		a.notAssessed(f, al.rng.Start.Line, "%s: version_template.algorithm is not a literal or a resolvable variable default or local", who)
		return
	}
	s, ok := al.str()
	if !ok {
		return
	}
	algo, o, prim, ok := kmsAlgorithm(s)
	if !ok {
		return
	}
	msg := fmt.Sprintf("%s uses version_template.algorithm %s (%s). The key is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, s, algo)
	if prim == "pke" {
		msg += " Data encrypted to an RSA decryption key can be recorded now and decrypted later (harvest-now-decrypt-later)."
	}
	a.add(f, al.rng.Start.Line, al.rng.Start.Column, RuleGoogleKMSKeyQV, "", verdict.Broken, category.QuantumVulnerable, algo, prim, who+" version_template.algorithm", o, msg, kmsFix)
}

const caFix = "Use EC_P384_SHA384 or RSA 3072+ for CA keys now, and plan ML-DSA once Certificate Authority Service and your clients support it. " +
	"Source: https://registry.terraform.io/providers/hashicorp/google/latest/docs/resources/privateca_certificate_authority"

func (a *analyzer) privateCA(f parsedFile, b *hclsyntax.Block, body *hclsyntax.Body) {
	al := a.attr(body, "algorithm")
	who := resName(b)
	if al.st == stUnresolved {
		a.notAssessed(f, al.rng.Start.Line, "%s: key_spec.algorithm is not a literal or a resolvable variable default or local", who)
		return
	}
	s, ok := al.str()
	if !ok {
		if a.attr(body, "cloud_kms_key_version").st != stAbsent {
			a.notAssessed(f, b.DefRange().Start.Line, "%s: key_spec.cloud_kms_key_version refers to a Cloud KMS key; its algorithm is not visible here", who)
		}
		return
	}
	u := strings.ToUpper(s)
	line, col := al.rng.Start.Line, al.rng.Start.Column
	if strings.HasPrefix(u, "EC_P256") {
		sev, kind := "critical", "self-signed root CA"
		if t, ok := a.attr(b.Body, "type").str(); ok && strings.ToUpper(t) == "SUBORDINATE" {
			sev, kind = "high", "subordinate CA"
		}
		o, _ := oid.Lookup("P-256")
		a.add(f, line, col, RuleGooglePrivateCAP256, sev, verdict.Broken, category.QuantumVulnerable, "ECDSA P-256", "signature", who+" key_spec.algorithm", o,
			fmt.Sprintf("%s is a %s with key_spec.algorithm %s. Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15. P-256 is classically secure, not broken, but quantum-vulnerable.", who, kind, s),
			caFix)
		return
	}
	var algo, o string
	switch {
	case strings.HasPrefix(u, "EC_P384"):
		algo, _ = "ECDSA P-384", ""
		o, _ = oid.Lookup("P-384")
	case strings.HasPrefix(u, "RSA_"):
		algo, o = "RSA", oid.RSA
		for _, p := range strings.Split(u, "_") {
			if n, err := strconv.Atoi(p); err == nil && n >= 1024 {
				algo = fmt.Sprintf("RSA-%d", n)
			}
		}
	default:
		return
	}
	a.add(f, line, col, RuleGooglePrivateCAQV, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", who+" key_spec.algorithm", o,
		fmt.Sprintf("%s signs certificates with key_spec.algorithm %s (%s), which is classically secure but quantum-vulnerable (Shor).", who, s, algo), caFix)
}
