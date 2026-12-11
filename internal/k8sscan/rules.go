// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"sort"

	"github.com/radumarias/pqcscope-infra/internal/rules"
)

// Rule is the shared rules.Rule.
type Rule = rules.Rule

// Rule ids.
const (
	RuleSecretCertQV        = "k8s-tls-secret-cert-quantum-vulnerable"
	RuleSecretP256CA        = "k8s-tls-secret-ecdsa-p256-ca"
	RuleSecretPrivateKey    = "k8s-tls-secret-private-key-committed"
	RuleNginxCurveClassical = "ingress-nginx-ssl-ecdh-curve-classical-only"
	RuleNginxProtocolsNo13  = "ingress-nginx-ssl-protocols-no-tls13"
	RuleNginxCiphersRSA     = "ingress-nginx-ssl-ciphers-static-rsa"
	RuleCertManagerKeyQV    = "cert-manager-certificate-key-quantum-vulnerable"
	RuleCertManagerP256CA   = "cert-manager-ca-ecdsa-p256"
)

// Sources.
const (
	srcK8sTLSSecret   = "https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets"
	srcNginxConfigMap = "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/configmap/"
	srcNginxAnnot     = "https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/#ssl-ciphers"
	srcNginxBlog      = "https://blog.nginx.org/blog/pqc-nginx"
	srcECDHEMLKEM     = "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"
	srcCMPrivateKey   = "https://cert-manager.io/docs/reference/api-docs/#cert-manager.io/v1.CertificatePrivateKey"
	srcCMIngress      = "https://cert-manager.io/docs/usage/ingress/#supported-annotations"
	srcChromeP256     = "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
	srcNISTIR8547     = "NIST IR 8547 (final, 27 Oct 2026): RSA, ECDSA and EdDSA deprecated after 2030, disallowed after 2035; quantum-vulnerable key establishment likewise"
)

var allRules = []Rule{
	{
		ID:      RuleSecretCertQV,
		Surface: "kubernetes",
		Title:   "TLS Secret holds a certificate with a quantum-vulnerable key",
		Description: "A Secret of type kubernetes.io/tls carries a certificate in tls.crt whose key is RSA, ECDSA or EdDSA. " +
			"These are classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates them after 2030 and disallows them after 2035.",
		Severity: "medium",
		Priority: "signatures",
		Sources:  []string{srcK8sTLSSecret, srcNISTIR8547},
	},
	{
		ID:      RuleSecretP256CA,
		Surface: "kubernetes",
		Title:   "TLS Secret holds an ECDSA P-256 CA certificate",
		Description: "tls.crt is a CA certificate with an ECDSA P-256 key. Chrome intends to stop trusting CA keys that use ECDSA P-256 (secp256r1) as of 15 March 2027. " +
			"P-256 is classically secure, not broken, but quantum-vulnerable. A self-signed root is critical; another CA certificate is high.",
		Severity: "critical",
		Priority: "ecdsa-p256",
		Sources:  []string{srcChromeP256, srcK8sTLSSecret, srcNISTIR8547},
	},
	{
		ID:      RuleSecretPrivateKey,
		Surface: "kubernetes",
		Title:   "TLS Secret with its private key committed to the repository",
		Description: "tls.key of a kubernetes.io/tls Secret holds a PEM private key. Base64 is an encoding, not encryption: anyone with read access has the key. " +
			"The key bytes are never written to a report.",
		Severity: "high",
		Priority: "signatures",
		Sources:  []string{srcK8sTLSSecret},
	},
	{
		ID:      RuleNginxCurveClassical,
		Surface: "ingress-nginx",
		Title:   "ingress-nginx ssl-ecdh-curve lists no ML-KEM hybrid group",
		Description: "The ingress-nginx ssl-ecdh-curve setting becomes nginx ssl_ecdh_curve. A list with only classical groups (or one that removes the hybrid) " +
			"replaces the OpenSSL default list, so X25519MLKEM768 is not offered. Recorded traffic is exposed to harvest-now-decrypt-later. The ingress-nginx default is auto.",
		Severity: "high",
		Priority: "hndl",
		Sources:  []string{srcNginxConfigMap, srcNginxBlog, srcNISTIR8547},
	},
	{
		ID:      RuleNginxProtocolsNo13,
		Surface: "ingress-nginx",
		Title:   "ingress-nginx ssl-protocols leaves out TLS 1.3",
		Description: "Hybrid ML-KEM key exchange groups such as X25519MLKEM768 are defined for TLS 1.3 only. An ssl-protocols list without TLSv1.3 " +
			"therefore rules out post-quantum key exchange for every client. The ingress-nginx default is \"TLSv1.2 TLSv1.3\".",
		Severity: "high",
		Priority: "hndl",
		Sources:  []string{srcNginxConfigMap, srcECDHEMLKEM, srcNISTIR8547},
	},
	{
		ID:      RuleNginxCiphersRSA,
		Surface: "ingress-nginx",
		Title:   "ingress-nginx ssl-ciphers allows only static RSA key exchange",
		Description: "Every cipher in the ssl-ciphers list (ConfigMap key or nginx.ingress.kubernetes.io/ssl-ciphers annotation) uses RSA key transport, " +
			"so TLS 1.2 sessions have no forward secrecy and their keys are quantum-vulnerable: recorded traffic is exposed to harvest-now-decrypt-later. " +
			"The list applies to TLS 1.2 and below; TLS 1.3 suites are configured separately.",
		Severity: "medium",
		Priority: "hndl",
		Sources:  []string{srcNginxConfigMap, srcNginxAnnot, srcNISTIR8547},
	},
	{
		ID:      RuleCertManagerKeyQV,
		Surface: "cert-manager",
		Title:   "cert-manager Certificate key algorithm is quantum-vulnerable",
		Description: "cert-manager generates RSA, ECDSA or Ed25519 keys only; with no privateKey.algorithm it uses RSA 2048, and ECDSA defaults to 256 bits. " +
			"All are classically secure but quantum-vulnerable; NIST IR 8547 deprecates them after 2030 and disallows them after 2035. " +
			"Also raised for the Certificate cert-manager's ingress-shim creates from cert-manager.io/issuer or cluster-issuer annotations.",
		Severity: "medium",
		Priority: "signatures",
		Sources:  []string{srcCMPrivateKey, srcCMIngress, srcNISTIR8547},
	},
	{
		ID:      RuleCertManagerP256CA,
		Surface: "cert-manager",
		Title:   "cert-manager CA Certificate with an ECDSA P-256 key",
		Description: "A Certificate with isCA: true and privateKey ECDSA size 256 (the ECDSA default). Chrome intends to stop trusting CA keys that use ECDSA P-256 " +
			"as of 15 March 2027. Critical when the issuerRef is a selfSigned Issuer or ClusterIssuer in the scanned tree (a root CA), high otherwise.",
		Severity: "critical",
		Priority: "ecdsa-p256",
		Sources:  []string{srcChromeP256, srcCMPrivateKey, srcNISTIR8547},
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
	panic("k8sscan: unknown rule " + id)
}
