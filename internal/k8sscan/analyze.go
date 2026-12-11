// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/finding"
	"github.com/radumarias/pqcscope-common/oid"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/certscan"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

type valuesSrc struct {
	file string
	node *yaml.Node
}

type analyzer struct {
	rep     *Report
	objects []object
	values  []valuesSrc
	meta    []resultMeta      // parallel to rep.Results
	cur     resultMeta        // the object being analysed
	issuers map[string]object // "Issuer/ns/name" or "ClusterIssuer//name"
	secrets map[string]object // "ns/name" and "/name"
}

func (a *analyzer) run() {
	for _, o := range a.objects {
		switch {
		case isCertManager(o) && (o.kind == "Issuer" || o.kind == "ClusterIssuer"):
			ns := o.namespace
			if o.kind == "ClusterIssuer" {
				ns = ""
			}
			a.issuers[o.kind+"/"+ns+"/"+o.name] = o
		case o.kind == "Secret" && o.apiVersion == "v1":
			a.secrets[o.namespace+"/"+o.name] = o
			a.secrets["/"+o.name] = o
		}
	}
	for _, o := range a.objects {
		a.cur = resultMeta{id: o.kind + "/" + o.name, rendered: o.rendered}
		if a.ingressControllers(o) {
			continue
		}
		switch {
		case o.kind == "Secret" && o.apiVersion == "v1" && scalar(get(o.node, "type")) == "kubernetes.io/tls":
			a.tlsSecret(o)
		case o.kind == "Ingress" && strings.HasPrefix(o.apiVersion, "networking.k8s.io/") || o.kind == "Ingress" && strings.HasPrefix(o.apiVersion, "extensions/"):
			a.ingress(o)
		case o.kind == "ConfigMap" && o.apiVersion == "v1" && isIngressNginxConfigMap(o):
			a.nginxSettings(o.file, get(o.node, "data"), "ConfigMap "+o.name)
		case isCertManager(o) && o.kind == "Certificate":
			a.certificate(o)
		case isCertManager(o) && o.kind == "Issuer":
			a.caIssuer(o)
		case isCertManager(o) && o.kind == "ClusterIssuer":
			a.caIssuer(o)
		}
	}
	a.cur = resultMeta{}
	for _, v := range a.values {
		a.helmValues(v)
	}
}

type resultMeta struct {
	id       string
	rendered bool
}

func isCertManager(o object) bool { return strings.HasPrefix(o.apiVersion, "cert-manager.io/") }

func isIngressNginxConfigMap(o object) bool {
	for _, s := range []string{o.name, o.namespace, scalar(get(o.node, "metadata", "labels", "app.kubernetes.io/name"))} {
		if strings.Contains(s, "ingress-nginx") || strings.Contains(s, "nginx-ingress") {
			return true
		}
	}
	return false
}

func (a *analyzer) add(file string, line int, ruleID, sev string, v verdict.Verdict, c category.Category, algo, primitive, api, o, msg, fix string) {
	r := ruleByID(ruleID)
	if sev == "" {
		sev = r.Severity
	}
	a.meta = append(a.meta, a.cur)
	a.rep.Results = append(a.rep.Results, result.Result{
		RuleID: ruleID,
		Finding: finding.Finding{
			File:           file,
			Line:           line,
			Column:         1,
			Algorithm:      algo,
			Primitive:      primitive,
			API:            api,
			OID:            o,
			Verdict:        v,
			Category:       c,
			Severity:       sev,
			Priority:       r.Priority,
			Message:        msg,
			Recommendation: fix,
		},
	})
}

func (a *analyzer) notAssessed(file string, line int, format string, args ...any) {
	a.rep.NotAssessed = append(a.rep.NotAssessed, NotAssessed{Path: file, Line: line, Reason: fmt.Sprintf(format, args...)})
}

func objName(o object) string {
	name := strings.ReplaceAll(o.name, Unresolved, "<template>")
	if o.namespace != "" {
		return fmt.Sprintf("%s %s/%s", o.kind, strings.ReplaceAll(o.namespace, Unresolved, "<template>"), name)
	}
	return fmt.Sprintf("%s %s", o.kind, name)
}

// secretValue returns the decoded value of key in data (base64) or stringData.
func secretValue(o object, key string) (val []byte, line int, present, decoded bool) {
	if n := get(o.node, "data", key); n != nil {
		line = lineOf(keyNode(get(o.node, "data"), key), o.line)
		s := strings.Join(strings.Fields(n.Value), "")
		if s == "" {
			return nil, line, false, false
		}
		b, err := base64.StdEncoding.DecodeString(s)
		return b, line, true, err == nil
	}
	if n := get(o.node, "stringData", key); n != nil {
		line = lineOf(keyNode(get(o.node, "stringData"), key), o.line)
		if strings.TrimSpace(n.Value) == "" {
			return nil, line, false, false
		}
		return []byte(n.Value), line, true, true
	}
	return nil, 0, false, false
}

func (a *analyzer) tlsSecret(o object) {
	who := objName(o)
	if crt, line, present, ok := secretValue(o, "tls.crt"); present {
		var cert *x509.Certificate
		if ok {
			for rest := crt; ; {
				var blk *pem.Block
				blk, rest = pem.Decode(rest)
				if blk == nil {
					break
				}
				if blk.Type == "CERTIFICATE" {
					cert, _ = x509.ParseCertificate(blk.Bytes)
					break
				}
			}
		}
		switch {
		case cert == nil:
			a.notAssessed(o.file, line, "%s: tls.crt is not a base64-encoded PEM certificate (placeholder or templated?)", who)
		default:
			a.secretCert(o, who, line, cert)
		}
	}
	if key, line, present, ok := secretValue(o, "tls.key"); present {
		blk, _ := pem.Decode(key)
		if !ok || blk == nil || !strings.Contains(blk.Type, "PRIVATE KEY") {
			a.notAssessed(o.file, line, "%s: tls.key is not a base64-encoded PEM private key (placeholder or templated?)", who)
			return
		}
		algo, o2 := privateKeyAlgorithm(blk)
		a.add(o.file, line, RuleSecretPrivateKey, "", verdict.Broken, category.HardcodedKey, algo, "signature", "Secret tls.key", o2,
			fmt.Sprintf("%s commits its private key (%s) in tls.key. Base64 is not encryption; the key bytes are not included in this report.", who, algo),
			"Treat the key as compromised: rotate the certificate, remove the Secret from the repository and its history, and create it at deploy time (cert-manager, External Secrets, Sealed Secrets or SOPS).")
	}
}

func publicKeyAlgorithm(pub any) (algo, o string, curve string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen()), oid.RSA, ""
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		d, _ := oid.Lookup(name)
		return "ECDSA " + name, d, name
	case ed25519.PublicKey:
		return "Ed25519", oid.Ed25519, ""
	}
	return "unknown", "", ""
}

func privateKeyAlgorithm(blk *pem.Block) (string, string) {
	var key any
	var err error
	switch blk.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(blk.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
	default:
		return "unknown", ""
	}
	if err != nil {
		return "unknown", ""
	}
	if s, ok := key.(crypto.Signer); ok {
		algo, o, _ := publicKeyAlgorithm(s.Public())
		return algo, o
	}
	return "unknown", ""
}

func (a *analyzer) secretCert(o object, who string, line int, cert *x509.Certificate) {
	algo, o2, curve := publicKeyAlgorithm(cert.PublicKey)
	if algo == "unknown" {
		a.notAssessed(o.file, line, "%s: tls.crt key algorithm %s is not one this scanner classifies", who, cert.PublicKeyAlgorithm)
		return
	}
	subject := cert.Subject.String()
	defer a.validity(o.file, line, who, cert.NotAfter, algo)
	if cert.IsCA && curve == "P-256" {
		selfSigned := cert.CheckSignatureFrom(cert) == nil && cert.Subject.String() == cert.Issuer.String()
		sev, what := "high", "CA certificate"
		if selfSigned {
			sev, what = "critical", "self-signed root CA certificate"
		}
		a.add(o.file, line, RuleSecretP256CA, sev, verdict.Broken, category.QuantumVulnerable, algo, "signature", "Secret tls.crt", o2,
			fmt.Sprintf("%s holds an ECDSA P-256 %s (subject %s). Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15. P-256 is classically secure, not broken, but quantum-vulnerable.", who, what, subject),
			"Re-issue the CA under a P-384 or RSA 3072+ key before 2027-03-15 and plan ML-DSA certificates.")
		return
	}
	a.add(o.file, line, RuleSecretCertQV, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", "Secret tls.crt", o2,
		fmt.Sprintf("%s holds a certificate (subject %s) with a %s key, which is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, subject, algo),
		"Inventory the certificate, keep lifetimes short, and plan ML-DSA certificates once CAs and clients support them.")
}

// validity reports the expiry and NIST IR 8547 not-after checks the
// certificate inventory applies to certificate files, with the same rules.
func (a *analyzer) validity(file string, line int, who string, notAfter time.Time, algo string) {
	for _, c := range certscan.ValidityChecks(notAfter, algo, true) {
		a.meta = append(a.meta, a.cur)
		a.rep.Results = append(a.rep.Results, result.Result{
			RuleID: c.RuleID,
			Finding: finding.Finding{
				File: file, Line: line, Column: 1, Algorithm: algo, Primitive: "signature", API: "Secret tls.crt",
				Verdict: c.Verdict, Category: c.Category, Severity: c.Severity, Priority: certscan.RulePriority(c.RuleID),
				Message: who + ": " + c.Message, Recommendation: c.Recommendation,
			},
		})
	}
}

func (a *analyzer) ingress(o object) {
	who := objName(o)
	ann := get(o.node, "metadata", "annotations")
	if n := get(ann, "nginx.ingress.kubernetes.io/ssl-ciphers"); n != nil {
		a.ciphers(o.file, lineOf(keyNode(ann, "nginx.ingress.kubernetes.io/ssl-ciphers"), o.line), who+" annotation nginx.ingress.kubernetes.io/ssl-ciphers", n.Value)
	}
	issuerKey := ""
	for _, k := range []string{"cert-manager.io/cluster-issuer", "cert-manager.io/issuer"} {
		if get(ann, k) != nil {
			issuerKey = k
			break
		}
	}
	if issuerKey != "" {
		alg := scalar(get(ann, "cert-manager.io/private-key-algorithm"))
		size := scalar(get(ann, "cert-manager.io/private-key-size"))
		line := lineOf(keyNode(ann, issuerKey), o.line)
		if alg != "" {
			line = lineOf(keyNode(ann, "cert-manager.io/private-key-algorithm"), line)
		}
		a.keySpec(o.file, line, who+" (cert-manager ingress-shim Certificate)", alg, size, false, "", "annotation cert-manager.io/private-key-algorithm")
		return
	}
	for _, t := range seq(get(o.node, "spec", "tls")) {
		name := scalar(get(t, "secretName"))
		if name == "" || strings.Contains(name, Unresolved) {
			continue
		}
		if _, ok := a.secrets[o.namespace+"/"+name]; ok {
			continue
		}
		if _, ok := a.secrets["/"+name]; ok {
			continue
		}
		a.notAssessed(o.file, lineOf(keyNode(t, "secretName"), o.line), "%s serves the certificate in Secret %s, which is not in the scanned tree, so its key algorithm is not known", who, name)
	}
}

func seq(n *yaml.Node) []*yaml.Node {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

// nginxSettings checks ingress-nginx ssl-ecdh-curve, ssl-protocols and
// ssl-ciphers in a ConfigMap data block or Helm controller.config.
func (a *analyzer) nginxSettings(file string, data *yaml.Node, who string) {
	if data == nil {
		return
	}
	if n := get(data, "ssl-ecdh-curve"); n != nil {
		line := lineOf(keyNode(data, "ssl-ecdh-curve"), 0)
		list := n.Value
		res := tlsgroups.Classify(list)
		switch res.Outcome {
		case tlsgroups.ClassicalOnly:
			a.add(file, line, RuleNginxCurveClassical, "", verdict.Broken, category.HybridDisabled, res.Algorithm, "key-agree", who+" ssl-ecdh-curve", res.OID,
				fmt.Sprintf("%s sets ssl-ecdh-curve %q, which replaces the OpenSSL default group list and names no ML-KEM hybrid group, so X25519MLKEM768 is not offered. %s is classically secure but quantum-vulnerable; recorded traffic is exposed to harvest-now-decrypt-later.", who, list, res.Algorithm),
				"Remove ssl-ecdh-curve (the ingress-nginx default is auto), or put X25519MLKEM768 first on a controller built with OpenSSL 3.5 or later.")
		case tlsgroups.HybridRemoved:
			a.add(file, line, RuleNginxCurveClassical, "", verdict.Broken, category.HybridDisabled, res.Algorithm, "key-agree", who+" ssl-ecdh-curve", res.OID,
				fmt.Sprintf("%s sets ssl-ecdh-curve %q, which removes the hybrid group %s. Recorded traffic is exposed to harvest-now-decrypt-later.", who, list, res.Group),
				"Remove ssl-ecdh-curve (the ingress-nginx default is auto), or keep X25519MLKEM768 in the list.")
		}
	}
	if n := get(data, "ssl-protocols"); n != nil && !strings.Contains(n.Value, Unresolved) {
		toks := strings.Fields(n.Value)
		has13, known := false, len(toks) > 0
		for _, t := range toks {
			switch strings.ToLower(t) {
			case "tlsv1.3":
				has13 = true
			case "tlsv1", "tlsv1.1", "tlsv1.2", "sslv2", "sslv3":
			default:
				known = false
			}
		}
		if known && !has13 {
			a.add(file, lineOf(keyNode(data, "ssl-protocols"), 0), RuleNginxProtocolsNo13, "", verdict.Broken, category.HybridDisabled, "TLS 1.2", "key-agree", who+" ssl-protocols", "",
				fmt.Sprintf("%s sets ssl-protocols %q without TLSv1.3. Hybrid ML-KEM groups are defined for TLS 1.3 only, so no client can get post-quantum key exchange; recorded traffic is exposed to harvest-now-decrypt-later.", who, n.Value),
				"Add TLSv1.3 (the ingress-nginx default is \"TLSv1.2 TLSv1.3\").")
		}
	}
	if n := get(data, "ssl-ciphers"); n != nil {
		a.ciphers(file, lineOf(keyNode(data, "ssl-ciphers"), 0), who+" ssl-ciphers", n.Value)
	}
}

var staticRSACipher = regexp.MustCompile("^(TLS_RSA_WITH_[A-Z0-9_]+|(AES|CAMELLIA|DES|RC4|SEED|ARIA|IDEA)[A-Z0-9-]*)$")

// ciphers reports a list whose every cipher uses static RSA key exchange.
// Keywords, removals and anything not recognised keep it silent.
func (a *analyzer) ciphers(file string, line int, who, list string) {
	a.ciphersRule(file, line, RuleNginxCiphersRSA, who, list,
		"Use ECDHE ciphers (or drop the setting to use the ingress-nginx default list) and make sure TLS 1.3 is enabled for hybrid ML-KEM key exchange.")
}

// ciphersRule reports, under rule, a list whose every cipher uses static RSA
// key exchange.
func (a *analyzer) ciphersRule(file string, line int, rule, who, list, fix string) {
	if strings.Contains(list, Unresolved) || tlsgroups.IsTemplate(list) {
		return
	}
	toks := strings.FieldsFunc(list, func(r rune) bool { return r == ':' || r == ',' || r == ' ' })
	if len(toks) == 0 {
		return
	}
	for _, t := range toks {
		if !staticRSACipher.MatchString(strings.ToUpper(t)) || strings.Contains(strings.ToUpper(t), "PSK") {
			return
		}
	}
	a.add(file, line, rule, "", verdict.Broken, category.QuantumVulnerable, "RSA key transport", "key-agree", who, oid.RSA,
		fmt.Sprintf("%s %q lists only static RSA key exchange ciphers. TLS 1.2 sessions get no forward secrecy and an RSA key that is quantum-vulnerable; recorded traffic is exposed to harvest-now-decrypt-later.", who, list),
		fix)
}

func (a *analyzer) certificate(o object) {
	who := objName(o)
	pk := get(o.node, "spec", "privateKey")
	alg := scalar(get(pk, "algorithm"))
	size := scalar(get(pk, "size"))
	line := lineOf(keyNode(pk, "algorithm"), lineOf(keyNode(get(o.node, "spec"), "privateKey"), o.line))
	isCA := strings.EqualFold(scalar(get(o.node, "spec", "isCA")), "true")
	issuer := ""
	if isCA {
		ref := get(o.node, "spec", "issuerRef")
		kind := scalar(get(ref, "kind"))
		if kind == "" {
			kind = "Issuer"
		}
		ns := o.namespace
		if kind == "ClusterIssuer" {
			ns = ""
		}
		if is, ok := a.issuers[kind+"/"+ns+"/"+scalar(get(ref, "name"))]; ok && get(is.node, "spec", "selfSigned") != nil {
			issuer = "selfSigned"
		}
	}
	a.keySpec(o.file, line, who, alg, size, isCA, issuer, "spec.privateKey.algorithm")
}

// keySpec reports a cert-manager private key specification.
func (a *analyzer) keySpec(file string, line int, who, alg, size string, isCA bool, issuer, api string) {
	if strings.Contains(alg, Unresolved) || strings.ContainsAny(alg, "$({") {
		a.notAssessed(file, line, "%s: private key algorithm %q is not a literal (templated or substituted), so it is not known", who, strings.ReplaceAll(alg, Unresolved, "<template>"))
		return
	}
	var algo, o, note string
	switch strings.ToUpper(alg) {
	case "", "RSA":
		bits := 2048
		if n, err := strconv.Atoi(size); err == nil {
			bits = n
		} else if size == "" {
			note = " The size is unset, so cert-manager's RSA default of 2048 bits applies."
		}
		if alg == "" {
			note = " No algorithm is set, so cert-manager's default RSA 2048 applies."
			if size != "" {
				note = " No algorithm is set, so cert-manager's default RSA applies."
			}
		}
		algo, o = fmt.Sprintf("RSA-%d", bits), oid.RSA
	case "ECDSA":
		bits := 256
		if n, err := strconv.Atoi(size); err == nil {
			bits = n
		} else if size == "" {
			note = " The size is unset, so cert-manager's ECDSA default of 256 bits (P-256) applies."
		}
		curve := fmt.Sprintf("P-%d", bits)
		algo = "ECDSA " + curve
		o, _ = oid.Lookup(curve)
		if isCA && bits == 256 {
			sev, what := "high", "a CA certificate"
			if issuer == "selfSigned" {
				sev, what = "critical", "a self-signed root CA (issuerRef is a selfSigned issuer)"
			}
			a.add(file, line, RuleCertManagerP256CA, sev, verdict.Broken, category.QuantumVulnerable, algo, "signature", api, o,
				fmt.Sprintf("%s is %s with an ECDSA P-256 key.%s Chrome intends to stop trusting CA keys using ECDSA P-256 (secp256r1) as of 2027-03-15. P-256 is classically secure, not broken, but quantum-vulnerable.", who, what, note),
				"Set privateKey.algorithm ECDSA with size 384, or RSA with size 4096, for CA certificates, and plan ML-DSA when cert-manager and your clients support it.")
			return
		}
	case "ED25519":
		algo, o = "Ed25519", oid.Ed25519
	default:
		a.notAssessed(file, line, "%s: private key algorithm %q is not one of cert-manager's RSA, ECDSA or Ed25519", who, alg)
		return
	}
	a.add(file, line, RuleCertManagerKeyQV, "", verdict.Broken, category.QuantumVulnerable, algo, "signature", api, o,
		fmt.Sprintf("%s gets a %s key from cert-manager.%s The key is classically secure but quantum-vulnerable (Shor); NIST IR 8547 deprecates it after 2030 and disallows it after 2035.", who, algo, note),
		"cert-manager cannot issue post-quantum keys yet. Inventory the certificate, keep rotation on, and plan ML-DSA once cert-manager, your CA and clients support it.")
}

// caIssuer notes a CA issuer whose signing key is not in the scanned tree.
func (a *analyzer) caIssuer(o object) {
	sec := get(o.node, "spec", "ca", "secretName")
	if sec == nil || strings.Contains(sec.Value, Unresolved) {
		return
	}
	ns := o.namespace
	if o.kind == "ClusterIssuer" {
		ns = "cert-manager" // cluster resource namespace by default
	}
	if _, ok := a.secrets[ns+"/"+sec.Value]; ok {
		return
	}
	if _, ok := a.secrets["/"+sec.Value]; ok {
		return
	}
	for _, c := range a.objects {
		if isCertManager(c) && c.kind == "Certificate" && scalar(get(c.node, "spec", "secretName")) == sec.Value {
			return // the CA key comes from a Certificate in the tree
		}
	}
	a.notAssessed(o.file, sec.Line, "%s signs with the CA key in Secret %s, which is not in the scanned tree, so its algorithm is not known", objName(o), sec.Value)
}

// helmValues checks ingress-nginx controller.config in Helm values, at the
// top level or under an ingress-nginx subchart key.
func (a *analyzer) helmValues(v valuesSrc) {
	if cfg := get(v.node, "controller", "config"); cfg != nil {
		a.nginxSettings(v.file, cfg, "Helm values controller.config")
	}
	for i := 0; i+1 < len(v.node.Content); i += 2 {
		k := v.node.Content[i].Value
		if strings.Contains(k, "ingress-nginx") || strings.Contains(k, "nginx-ingress") {
			if cfg := get(v.node.Content[i+1], "controller", "config"); cfg != nil {
				a.nginxSettings(v.file, cfg, "Helm values "+k+".controller.config")
			}
		}
	}
}
