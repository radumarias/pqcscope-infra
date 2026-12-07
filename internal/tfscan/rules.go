// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import "sort"

// Rule describes one Terraform rule. Every rule carries the sources its wording
// and severity rest on; a rule without a citable vendor page is not added.
type Rule struct {
	ID          string
	Surface     string
	Title       string
	Description string
	Severity    string // info, low, medium, high, critical
	Priority    string // hndl, ecdsa-p256, signatures, inventory
	Sources     []string
}

// Rule ids.
const (
	RuleLBPolicyClassical = "aws-lb-listener-ssl-policy-classical"
	RuleLBPolicyUnset     = "aws-lb-listener-ssl-policy-unset"
	RuleLBPolicyPQ        = "aws-lb-listener-ssl-policy-pq"
	RuleACMKeyQV          = "aws-acm-certificate-key-quantum-vulnerable"
	RuleACMKeyWeakRSA     = "aws-acm-certificate-key-rsa-below-2048"
	RuleTLSKeyQV          = "tls-private-key-quantum-vulnerable"
	RuleTLSKeyWeakRSA     = "tls-private-key-rsa-below-2048"
	RuleTLSCertP256CA     = "tls-self-signed-cert-ecdsa-p256-ca"
	RuleTLSCertQV         = "tls-cert-quantum-vulnerable"
)

// Sources.
const (
	srcALBPolicies  = "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html"
	srcNLBPolicies  = "https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html"
	srcTFLBListener = "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lb_listener"
	srcACMAlgs      = "https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate.html#algorithms"
	srcTFACM        = "https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/acm_certificate"
	srcTFTLSKey     = "https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/private_key"
	srcTFTLSSelf    = "https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/self_signed_cert"
	srcTFTLSReq     = "https://registry.terraform.io/providers/hashicorp/tls/latest/docs/resources/cert_request"
	srcChromeP256   = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
	srcNISTIR8547   = "NIST IR 8547 (final, 27 Oct 2026): RSA, ECDSA and EdDSA deprecated after 2030, disallowed after 2035; quantum-vulnerable key establishment likewise"
)

var allRules = []Rule{
	{
		ID:      RuleLBPolicyClassical,
		Surface: "terraform-aws",
		Title:   "Load balancer listener uses a security policy with no post-quantum key exchange",
		Description: "The listener's ssl_policy is a documented ELBSecurityPolicy-* policy whose key exchange groups are classical only " +
			"(x25519, secp256r1, secp384r1, secp521r1). AWS documents that only policies with PQ in the name offer hybrid ML-KEM groups " +
			"(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). The classical groups are classically secure but quantum-vulnerable; " +
			"recorded traffic is exposed to harvest-now-decrypt-later.",
		Severity: "high",
		Priority: "hndl",
		Sources:  []string{srcALBPolicies, srcNLBPolicies, srcTFLBListener, srcNISTIR8547},
	},
	{
		ID:      RuleLBPolicyUnset,
		Surface: "terraform-aws",
		Title:   "HTTPS/TLS listener sets no ssl_policy, so the provider default (no post-quantum key exchange) applies",
		Description: "An aws_lb_listener with protocol HTTPS or TLS and no ssl_policy gets the provider default ELBSecurityPolicy-2016-08, " +
			"which offers classical groups only. (AWS documents the console default as a PQ policy, but the AWS CLI, CloudFormation and the CDK default to ELBSecurityPolicy-2016-08, and so does the provider.)",
		Severity: "high",
		Priority: "hndl",
		Sources:  []string{srcTFLBListener, srcALBPolicies, srcNLBPolicies, srcNISTIR8547},
	},
	{
		ID:      RuleLBPolicyPQ,
		Surface: "terraform-aws",
		Title:   "Load balancer listener uses a post-quantum (hybrid ML-KEM) security policy",
		Description: "The listener's ssl_policy offers hybrid ML-KEM key exchange on TLS 1.3 according to AWS's documented group tables. " +
			"Inventory only: clients must support ML-KEM to use it, and TLS 1.2 connections still use a classical group.",
		Severity: "info",
		Priority: "inventory",
		Sources:  []string{srcALBPolicies, srcNLBPolicies},
	},
	{
		ID:      RuleACMKeyQV,
		Surface: "terraform-aws",
		Title:   "ACM certificate key algorithm is quantum-vulnerable",
		Description: "aws_acm_certificate.key_algorithm names an RSA or ECDSA key. ACM supports only RSA and ECDSA keys, so there is no post-quantum choice today; " +
			"the finding inventories the key for the NIST IR 8547 timeline (deprecated after 2030, disallowed after 2035). RSA and ECDSA are classically secure, not broken.",
		Severity: "medium",
		Priority: "signatures",
		Sources:  []string{srcACMAlgs, srcTFACM, srcNISTIR8547},
	},
	{
		ID:          RuleACMKeyWeakRSA,
		Surface:     "terraform-aws",
		Title:       "ACM certificate uses an RSA key under 2048 bits",
		Description: "aws_acm_certificate.key_algorithm is RSA_1024. ACM lists RSA_1024 as available for imported certificates only; the key is also quantum-vulnerable.",
		Severity:    "high",
		Priority:    "signatures",
		Sources:     []string{srcACMAlgs, srcTFACM},
	},
	{
		ID:      RuleTLSKeyQV,
		Surface: "terraform-tls",
		Title:   "tls_private_key generates a quantum-vulnerable key",
		Description: "The hashicorp/tls provider only generates RSA, ECDSA and ED25519 keys. All three are classically secure but quantum-vulnerable (Shor); " +
			"NIST IR 8547 deprecates them after 2030 and disallows them after 2035. The ECDSA curve defaults to P224 when ecdsa_curve is unset.",
		Severity: "medium",
		Priority: "signatures",
		Sources:  []string{srcTFTLSKey, srcNISTIR8547},
	},
	{
		ID:          RuleTLSKeyWeakRSA,
		Surface:     "terraform-tls",
		Title:       "tls_private_key generates an RSA key under 2048 bits",
		Description: "rsa_bits is below 2048. The key is classically weak as well as quantum-vulnerable.",
		Severity:    "high",
		Priority:    "signatures",
		Sources:     []string{srcTFTLSKey},
	},
	{
		ID:      RuleTLSCertP256CA,
		Surface: "terraform-tls",
		Title:   "tls_self_signed_cert is a root CA with an ECDSA P-256 key",
		Description: "A self-signed certificate with is_ca_certificate = true whose private_key_pem is a tls_private_key with algorithm ECDSA and ecdsa_curve P256. " +
			"Chrome intends to stop trusting CA keys that use ECDSA P-256 (secp256r1) as of 15 March 2027. P-256 is classically secure, not broken, but quantum-vulnerable.",
		Severity: "critical",
		Priority: "ecdsa-p256",
		Sources:  []string{srcChromeP256, srcTFTLSSelf, srcNISTIR8547},
	},
	{
		ID:      RuleTLSCertQV,
		Surface: "terraform-tls",
		Title:   "tls_self_signed_cert or tls_cert_request is bound to a quantum-vulnerable key",
		Description: "The certificate or request's private_key_pem refers to a tls_private_key with a classical algorithm (RSA, ECDSA or ED25519). " +
			"The resulting certificate or CSR is a quantum-vulnerable signature asset. A self-signed CA with ECDSA P-256 gets the critical Chrome-distrust rule instead.",
		Severity: "medium",
		Priority: "signatures",
		Sources:  []string{srcTFTLSSelf, srcTFTLSReq, srcNISTIR8547},
	},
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
	panic("tfscan: unknown rule " + id)
}
