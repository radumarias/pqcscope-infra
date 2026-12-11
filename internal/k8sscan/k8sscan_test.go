// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const fixtures = "../../testdata"

func scanDir(t *testing.T, sub string) *Report {
	t.Helper()
	rep, err := Scan(filepath.Join(fixtures, sub))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// got lists findings as "file:line severity rule algorithm".
func got(rep *Report) []string {
	var out []string
	for _, r := range rep.Results {
		out = append(out, fmt.Sprintf("%s:%d %s %s %s", r.File, r.Line, r.Severity, r.RuleID, r.Algorithm))
	}
	return out
}

func expect(t *testing.T, rep *Report, want []string) {
	t.Helper()
	g := got(rep)
	if strings.Join(g, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(g, "\n"), strings.Join(want, "\n"))
	}
}

func notAssessed(rep *Report) string {
	var b strings.Builder
	for _, n := range rep.NotAssessed {
		fmt.Fprintf(&b, "%s:%d %s\n", n.Path, n.Line, n.Reason)
	}
	return b.String()
}

func TestKubernetesFixtures(t *testing.T) {
	rep := scanDir(t, "kubernetes")
	expect(t, rep, []string{
		"ingress-nginx-configmap.yaml:9 high ingress-nginx-ssl-ecdh-curve-classical-only X25519",
		"ingress-nginx-configmap.yaml:10 high ingress-nginx-ssl-protocols-no-tls13 TLS 1.2",
		"ingress-nginx-configmap.yaml:11 medium ingress-nginx-ssl-ciphers-static-rsa RSA key transport",
		"ingress.yaml:9 medium ingress-nginx-ssl-ciphers-static-rsa RSA key transport",
		"ingress.yaml:37 medium cert-manager-certificate-key-quantum-vulnerable ECDSA P-384",
		"ingress.yaml:50 medium cert-manager-certificate-key-quantum-vulnerable RSA-2048",
		"secrets-expiry.yaml:9 low cert-expired RSA-2048",
		"secrets-expiry.yaml:9 medium k8s-tls-secret-cert-quantum-vulnerable RSA-2048",
		"secrets.yaml:10 medium k8s-tls-secret-cert-quantum-vulnerable RSA-2048",
		"secrets.yaml:11 high k8s-tls-secret-private-key-committed RSA-2048",
		"secrets.yaml:20 high cert-not-after-2035 ECDSA P-256",
		"secrets.yaml:20 critical k8s-tls-secret-ecdsa-p256-ca ECDSA P-256",
	})
	if rep.FilesScanned != 5 {
		t.Errorf("FilesScanned = %d, want 5", rep.FilesScanned)
	}
	na := notAssessed(rep)
	for _, want := range []string{
		"ingress.yaml:28 Ingress web/forward-secret serves the certificate in Secret secret-from-elsewhere",
		"secrets.yaml:39 Secret placeholder-tls: tls.crt is not a base64-encoded PEM certificate",
		"secrets.yaml:40 Secret placeholder-tls: tls.key is not a base64-encoded PEM private key",
	} {
		if !strings.Contains(na, want) {
			t.Errorf("not assessed lacks %q:\n%s", want, na)
		}
	}
}

func TestNegativeFixturesAreSilent(t *testing.T) {
	rep := scanDir(t, "kubernetes/negative")
	if len(rep.Results) != 0 || len(rep.NotAssessed) != 0 {
		t.Fatalf("want nothing, got %v\n%s", got(rep), notAssessed(rep))
	}
}

func TestPrivateKeyBytesNeverReported(t *testing.T) {
	rep := scanDir(t, "kubernetes")
	src, err := os.ReadFile(filepath.Join(fixtures, "kubernetes", "secrets.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var docs yaml.Node
	if err := yaml.Unmarshal(src, &docs); err != nil {
		t.Fatal(err)
	}
	key := scalar(get(docs.Content[0], "data", "tls.key"))
	if len(key) < 100 {
		t.Fatal("test setup: no key in the first document")
	}
	for _, r := range rep.Results {
		if strings.Contains(r.Message, key[:40]) || strings.Contains(r.Message, "PRIVATE KEY-----") {
			t.Fatalf("finding leaks key material: %s", r.Message)
		}
	}
}

func TestCertManagerFixtures(t *testing.T) {
	rep := scanDir(t, "cert-manager")
	expect(t, rep, []string{
		"certificates.yaml:13 critical cert-manager-ca-ecdsa-p256 ECDSA P-256",
		"certificates.yaml:30 high cert-manager-ca-ecdsa-p256 ECDSA P-256",
		"certificates.yaml:44 medium cert-manager-certificate-key-quantum-vulnerable RSA-4096",
		"certificates.yaml:50 medium cert-manager-certificate-key-quantum-vulnerable RSA-2048",
		"certificates.yaml:71 medium cert-manager-certificate-key-quantum-vulnerable Ed25519",
	})
	na := notAssessed(rep)
	for _, want := range []string{
		"certificates.yaml:83 Certificate web/from-kustomize: private key algorithm \"$(KEY_ALGORITHM)\" is not a literal",
		"issuers.yaml:17 Issuer web/internal-ca signs with the CA key in Secret internal-ca-keypair",
	} {
		if !strings.Contains(na, want) {
			t.Errorf("not assessed lacks %q:\n%s", want, na)
		}
	}
	// The intermediate's size is unset: the message must say the default applies.
	for _, r := range rep.Results {
		if r.Line == 30 && !strings.Contains(r.Message, "default of 256 bits") {
			t.Errorf("intermediate message lacks the default note: %s", r.Message)
		}
		if r.Line == 50 && !strings.Contains(r.Message, "default RSA 2048") {
			t.Errorf("defaults message lacks the default note: %s", r.Message)
		}
	}
}

func TestHelmChart(t *testing.T) {
	rep := scanDir(t, "helm")
	// The chart has no selfSigned issuer of its own, so its CA is high.
	expect(t, rep, []string{
		"demo/templates/certificate.yaml:10 high cert-manager-ca-ecdsa-p256 ECDSA P-256",
		"demo/templates/ingress.yaml:7 medium ingress-nginx-ssl-ciphers-static-rsa RSA key transport",
		"demo/values.yaml:14 high ingress-nginx-ssl-ecdh-curve-classical-only P-384",
	})
	if want := "demo/templates/certificate.yaml:23 Certificate <template>-leaf: private key algorithm \"<template>\" is not a literal"; !strings.Contains(notAssessed(rep), want) {
		t.Errorf("not assessed lacks %q:\n%s", want, notAssessed(rep))
	}
}

func TestSelfSignedIssuerAcrossTree(t *testing.T) {
	// Scanning the whole tree, the chart's CA refers to the selfsigned
	// ClusterIssuer in testdata/cert-manager and becomes a root (critical).
	rep := scanDir(t, "")
	for _, r := range rep.Results {
		if r.File == "helm/demo/templates/certificate.yaml" && r.Line == 10 && r.Severity != "critical" {
			t.Fatalf("severity %s, want critical", r.Severity)
		}
	}
}

func TestRender(t *testing.T) {
	var values yaml.Node
	if err := yaml.Unmarshal([]byte("a:\n  b: ECDSA\n  n: 384\n"), &values); err != nil {
		t.Fatal(err)
	}
	src := "{{- if .Values.x }}\nalg: {{ .Values.a.b }}\nsize: {{ .Values.a.n | quote }}\nname: {{ include \"x\" . }}-y\nk: {{ .Values.missing | default \"RSA\" }}\nm: {{ .Values.missing }}\n{{- end }}\n"
	want := "\nalg: ECDSA\nsize: \"384\"\nname: " + Unresolved + "-y\nk: RSA\nm: " + Unresolved + "\n\n"
	if g := string(render([]byte(src), values.Content[0])); g != want {
		t.Fatalf("render:\n%q\nwant:\n%q", g, want)
	}
}

func TestCiphers(t *testing.T) {
	cases := map[string]bool{
		"AES128-GCM-SHA256:AES256-SHA":           true,
		"TLS_RSA_WITH_AES_128_CBC_SHA":           true,
		"ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA": false,
		"HIGH:!aNULL:!MD5":                       false,
		"DHE-RSA-AES256-GCM-SHA384":              false,
		"PSK-AES128-CBC-SHA":                     false,
		"":                                       false,
	}
	for list, want := range cases {
		a := &analyzer{rep: &Report{}}
		a.ciphers("f", 1, "x", list)
		if g := len(a.rep.Results) == 1; g != want {
			t.Errorf("%q: reported %v, want %v", list, g, want)
		}
	}
}

func TestRulesHaveSources(t *testing.T) {
	ids := map[string]bool{}
	for _, r := range Rules() {
		if len(r.Sources) == 0 || r.Title == "" || r.Severity == "" {
			t.Errorf("rule %s is incomplete", r.ID)
		}
		ids[r.ID] = true
	}
	if len(ids) != 14 {
		t.Fatalf("want 14 rules, got %d", len(ids))
	}
}

func TestEmptyAndSingleFile(t *testing.T) {
	rep, err := Scan(t.TempDir())
	if err != nil || len(rep.Results) != 0 || rep.FilesScanned != 0 {
		t.Fatalf("empty dir: %v %+v", err, rep)
	}
	rep, err = Scan(filepath.Join(fixtures, "cert-manager", "certificates.yaml"))
	if err != nil || len(rep.Results) != 5 {
		t.Fatalf("single file: %v %v", err, got(rep))
	}
}
