// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/oid"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Rule ids for Istio and Traefik.
const (
	RuleIstioCurvesClassical   = "istio-ecdh-curves-classical-only"
	RuleIstioMaxBelow13        = "istio-tls-max-protocol-below-tls13"
	RuleIstioCiphersRSA        = "istio-tls-cipher-suites-static-rsa"
	RuleTraefikCurvesClassical = "traefik-curve-preferences-classical-only"
	RuleTraefikMaxBelow13      = "traefik-tls-max-version-below-tls13"
	RuleTraefikCiphersRSA      = "traefik-cipher-suites-static-rsa"
)

const (
	srcIstioGateway = "https://istio.io/latest/docs/reference/config/networking/gateway/#ServerTLSSettings"
	srcIstioMesh    = "https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/#MeshConfig-TLSConfig"
	srcTraefikTLS   = "https://doc.traefik.io/traefik/https/tls/#tls-options"
	srcGo124TLS     = "https://go.dev/doc/go1.24#cryptotlspkgcryptotls"
	srcGatewayTLS   = "https://gateway-api.sigs.k8s.io/api-types/backendtlspolicy/"
)

var ingressRules = []Rule{
	{
		ID: RuleIstioCurvesClassical, Surface: "istio", Severity: "high", Priority: "hndl",
		Title: "Istio ecdhCurves lists no ML-KEM hybrid group",
		Description: "meshConfig.tlsDefaults.ecdhCurves replaces Envoy's default group list for the mesh's TLS. A list with only classical groups " +
			"(X25519, P-256, P-384) does not offer hybrid post-quantum key exchange; recorded traffic is exposed to harvest-now-decrypt-later.",
		Sources: []string{srcIstioMesh, srcNISTIR8547},
	},
	{
		ID: RuleIstioMaxBelow13, Surface: "istio", Severity: "high", Priority: "hndl",
		Title:       "Istio TLS maxProtocolVersion is below TLS 1.3",
		Description: "A Gateway server's tls.maxProtocolVersion of TLSV1_0, TLSV1_1 or TLSV1_2 rules out TLS 1.3, and hybrid ML-KEM groups are defined for TLS 1.3 only.",
		Sources:     []string{srcIstioGateway, srcECDHEMLKEM, srcNISTIR8547},
	},
	{
		ID: RuleIstioCiphersRSA, Surface: "istio", Severity: "medium", Priority: "hndl",
		Title: "Istio cipherSuites allow only static RSA key exchange",
		Description: "Every cipher in a Gateway server's tls.cipherSuites (or meshConfig.tlsDefaults.cipherSuites) uses RSA key transport: TLS 1.2 sessions have no forward secrecy " +
			"and a quantum-vulnerable key exchange, exposed to harvest-now-decrypt-later. The list does not affect TLS 1.3.",
		Sources: []string{srcIstioGateway, srcIstioMesh, srcNISTIR8547},
	},
	{
		ID: RuleTraefikCurvesClassical, Surface: "traefik", Severity: "high", Priority: "hndl",
		Title: "Traefik TLSOption curvePreferences lists no ML-KEM hybrid group",
		Description: "curvePreferences replaces Go's default group list, which offers X25519MLKEM768 from Go 1.24. A list with only classical curves " +
			"(CurveP256, CurveP384, CurveP521, X25519) turns hybrid post-quantum key exchange off; recorded traffic is exposed to harvest-now-decrypt-later.",
		Sources: []string{srcTraefikTLS, srcGo124TLS, srcNISTIR8547},
	},
	{
		ID: RuleTraefikMaxBelow13, Surface: "traefik", Severity: "high", Priority: "hndl",
		Title:       "Traefik TLSOption maxVersion is below TLS 1.3",
		Description: "maxVersion VersionTLS10, VersionTLS11 or VersionTLS12 rules out TLS 1.3, and hybrid ML-KEM groups are defined for TLS 1.3 only.",
		Sources:     []string{srcTraefikTLS, srcECDHEMLKEM, srcNISTIR8547},
	},
	{
		ID: RuleTraefikCiphersRSA, Surface: "traefik", Severity: "medium", Priority: "hndl",
		Title:       "Traefik TLSOption cipherSuites allow only static RSA key exchange",
		Description: "Every cipher in cipherSuites is a TLS_RSA_WITH_* suite: TLS 1.2 sessions have no forward secrecy and a quantum-vulnerable key exchange. cipherSuites does not affect TLS 1.3.",
		Sources:     []string{srcTraefikTLS, srcNISTIR8547},
	},
}

func init() { allRules = append(allRules, ingressRules...) }

// listValue joins a YAML sequence or returns a scalar.
func listValue(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	if n.Kind == yaml.SequenceNode {
		var parts []string
		for _, c := range n.Content {
			parts = append(parts, c.Value)
		}
		return strings.Join(parts, ":")
	}
	return n.Value
}

// curves reports a classical-only or hybrid-removed group list.
func (a *analyzer) curves(file string, line int, rule, who, list, fix string) {
	if strings.Contains(list, Unresolved) {
		return
	}
	res := tlsgroups.Classify(list)
	if res.Outcome == tlsgroups.Silent || res.Outcome == tlsgroups.HybridOffered {
		return
	}
	msg := fmt.Sprintf("%s %q names no ML-KEM hybrid group, so hybrid post-quantum key exchange is not offered. %s is classically secure but quantum-vulnerable; recorded traffic is exposed to harvest-now-decrypt-later.", who, list, res.Algorithm)
	if res.Outcome == tlsgroups.HybridRemoved {
		msg = fmt.Sprintf("%s %q removes the hybrid group %s. Recorded traffic is exposed to harvest-now-decrypt-later.", who, list, res.Group)
	}
	a.add(file, line, rule, "", verdict.Broken, category.HybridDisabled, res.Algorithm, "key-agree", who, res.OID, msg, fix)
}

// maxBelow13 reports a maximum TLS version under 1.3. ok lists the values
// that are below 1.3.
func (a *analyzer) maxBelow13(file string, line int, rule, who, v string, below map[string]bool, fix string) {
	if !below[strings.ToUpper(v)] {
		return
	}
	a.add(file, line, rule, "", verdict.Broken, category.HybridDisabled, "TLS 1.2 or lower", "key-agree", who, "",
		fmt.Sprintf("%s is %s, which rules out TLS 1.3. Hybrid ML-KEM groups are defined for TLS 1.3 only, so no client can get post-quantum key exchange; recorded traffic is exposed to harvest-now-decrypt-later.", who, v), fix)
}

var istioBelow13 = map[string]bool{"TLSV1_0": true, "TLSV1_1": true, "TLSV1_2": true}
var traefikBelow13 = map[string]bool{"VERSIONTLS10": true, "VERSIONTLS11": true, "VERSIONTLS12": true}

const istioCurveFix = "Remove ecdhCurves to use Envoy's defaults, or put X25519MLKEM768 first if your Istio/Envoy version supports it."
const istioCipherFix = "Use ECDHE cipher suites (or remove cipherSuites to use the defaults) and keep TLS 1.3 available."

// istioTLS checks a TLS settings block (Gateway server tls or mesh tlsDefaults).
func (a *analyzer) istioTLS(file, who string, tls *yaml.Node) {
	if tls == nil {
		return
	}
	if n := get(tls, "ecdhCurves"); n != nil {
		a.curves(file, lineOf(keyNode(tls, "ecdhCurves"), 0), RuleIstioCurvesClassical, who+" ecdhCurves", listValue(n), istioCurveFix)
	}
	if n := get(tls, "maxProtocolVersion"); n != nil {
		a.maxBelow13(file, lineOf(keyNode(tls, "maxProtocolVersion"), 0), RuleIstioMaxBelow13, who+" maxProtocolVersion", n.Value, istioBelow13,
			"Remove maxProtocolVersion or set it to TLSV1_3.")
	}
	if n := get(tls, "cipherSuites"); n != nil {
		a.ciphersRule(file, lineOf(keyNode(tls, "cipherSuites"), 0), RuleIstioCiphersRSA, who+" cipherSuites", listValue(n), istioCipherFix)
	}
}

func isIstio(o object) bool { return strings.HasPrefix(o.apiVersion, "networking.istio.io/") }
func isTraefik(o object) bool {
	return strings.HasPrefix(o.apiVersion, "traefik.io/") || strings.HasPrefix(o.apiVersion, "traefik.containo.us/")
}
func isGatewayAPI(o object) bool {
	return strings.HasPrefix(o.apiVersion, "gateway.networking.k8s.io/")
}

// ingressControllers handles Gateway API, Istio and Traefik objects. It
// reports whether o was one of them.
func (a *analyzer) ingressControllers(o object) bool {
	who := objName(o)
	switch {
	case isIstio(o) && o.kind == "Gateway":
		for i, srv := range seq(get(o.node, "spec", "servers")) {
			tls := get(srv, "tls")
			a.istioTLS(o.file, fmt.Sprintf("%s server %d tls", who, i), tls)
			a.secretRef(o, tls, "credentialName")
		}
	case isIstio(o) && o.kind == "DestinationRule":
		// Client-side TLS has no cipher or curve fields in DestinationRule;
		// only a credentialName that is not in the tree is noted.
		a.secretRef(o, get(o.node, "spec", "trafficPolicy", "tls"), "credentialName")
	case o.kind == "IstioOperator" && strings.HasPrefix(o.apiVersion, "install.istio.io/"):
		a.istioTLS(o.file, who+" meshConfig.tlsDefaults", get(o.node, "spec", "meshConfig", "tlsDefaults"))
	case o.kind == "ConfigMap" && o.apiVersion == "v1" && o.name == "istio" && get(o.node, "data", "mesh") != nil:
		// The mesh config is a YAML string; its lines are offset from the
		// ConfigMap's, so findings point at the mesh key.
		mesh := get(o.node, "data", "mesh")
		var n yaml.Node
		if yaml.Unmarshal([]byte(mesh.Value), &n) == nil && len(n.Content) > 0 {
			setLines(n.Content[0], lineOf(keyNode(get(o.node, "data"), "mesh"), o.line))
			a.istioTLS(o.file, who+" mesh tlsDefaults", get(n.Content[0], "tlsDefaults"))
		}
	case isTraefik(o) && o.kind == "TLSOption":
		spec := get(o.node, "spec")
		if n := get(spec, "curvePreferences"); n != nil {
			list := traefikCurves(listValue(n))
			a.curves(o.file, lineOf(keyNode(spec, "curvePreferences"), o.line), RuleTraefikCurvesClassical, who+" curvePreferences", list,
				"Remove curvePreferences to use Go's defaults (X25519MLKEM768 first from Go 1.24), or list X25519MLKEM768 first.")
		}
		if n := get(spec, "maxVersion"); n != nil {
			a.maxBelow13(o.file, lineOf(keyNode(spec, "maxVersion"), o.line), RuleTraefikMaxBelow13, who+" maxVersion", n.Value, traefikBelow13,
				"Remove maxVersion or set it to VersionTLS13.")
		}
		if n := get(spec, "cipherSuites"); n != nil {
			a.ciphersRule(o.file, lineOf(keyNode(spec, "cipherSuites"), o.line), RuleTraefikCiphersRSA, who+" cipherSuites", listValue(n),
				"Use TLS_ECDHE_* suites (or remove cipherSuites to use Go's defaults) and keep TLS 1.3 available.")
		}
	case isTraefik(o) && (o.kind == "IngressRoute" || o.kind == "IngressRouteTCP"):
		a.secretRef(o, get(o.node, "spec", "tls"), "secretName")
	case isGatewayAPI(o) && o.kind == "Gateway":
		for _, l := range seq(get(o.node, "spec", "listeners")) {
			for _, ref := range seq(get(l, "tls", "certificateRefs")) {
				kind := scalar(get(ref, "kind"))
				if kind != "" && kind != "Secret" {
					continue
				}
				a.secretRef(o, ref, "name")
			}
		}
	case isGatewayAPI(o) && o.kind == "BackendTLSPolicy":
		for _, ref := range seq(get(o.node, "spec", "validation", "caCertificateRefs")) {
			a.backendCA(o, ref)
		}
	default:
		return false
	}
	return true
}

// traefikCurves maps Go curve names (CurveP256) to the names tlsgroups knows.
func traefikCurves(list string) string {
	return strings.NewReplacer("CurveP256", "P-256", "CurveP384", "P-384", "CurveP521", "P-521").Replace(list)
}

// secretRef notes a TLS Secret reference that is not in the scanned tree.
func (a *analyzer) secretRef(o object, n *yaml.Node, key string) {
	name := scalar(get(n, key))
	if name == "" || strings.Contains(name, Unresolved) {
		return
	}
	if _, ok := a.secrets[o.namespace+"/"+name]; ok {
		return
	}
	if _, ok := a.secrets["/"+name]; ok {
		return
	}
	a.notAssessed(o.file, lineOf(keyNode(n, key), o.line), "%s uses the certificate in Secret %s, which is not in the scanned tree, so its key algorithm is not known", objName(o), name)
}

// backendCA checks the CA certificates a BackendTLSPolicy trusts, with the TLS
// Secret certificate rules.
func (a *analyzer) backendCA(o object, ref *yaml.Node) {
	name := scalar(get(ref, "name"))
	line := lineOf(keyNode(ref, "name"), o.line)
	var cm *object
	for i := range a.objects {
		c := a.objects[i]
		if c.kind == "ConfigMap" && c.name == name && (c.namespace == o.namespace || c.namespace == "" || o.namespace == "") {
			cm = &a.objects[i]
			break
		}
	}
	if cm == nil || scalar(get(ref, "kind")) != "ConfigMap" {
		a.notAssessed(o.file, line, "%s trusts CA certificates in %s %s, which is not in the scanned tree", objName(o), scalar(get(ref, "kind")), name)
		return
	}
	data := get(cm.node, "data", "ca.crt")
	if data == nil {
		a.notAssessed(cm.file, cm.line, "%s has no ca.crt for %s", objName(*cm), objName(o))
		return
	}
	rest := []byte(data.Value)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(blk.Bytes); err == nil {
			a.secretCert(*cm, objName(*cm)+" ca.crt (trusted by "+objName(o)+")", lineOf(keyNode(get(cm.node, "data"), "ca.crt"), cm.line), cert)
		}
	}
}

var _ = oid.RSA
