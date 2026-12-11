// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"os/exec"
	"strings"
	"testing"
)

func TestKustomizeFallback(t *testing.T) {
	rep, err := ScanWith(fixtures+"/kustomize", Options{Render: false})
	if err != nil {
		t.Fatal(err)
	}
	expect(t, rep, []string{
		"base/certificate.yaml:9 medium cert-manager-certificate-key-quantum-vulnerable RSA-2048",
		"overlays/prod/kustomization.yaml:11 high cert-not-after-2035 ECDSA P-256",
		"overlays/prod/kustomization.yaml:11 critical k8s-tls-secret-ecdsa-p256-ca ECDSA P-256",
		"overlays/prod/kustomization.yaml:15 high ingress-nginx-ssl-protocols-no-tls13 TLS 1.2",
		"overlays/prod/kustomization.yaml:16 high ingress-nginx-ssl-ecdh-curve-classical-only P-256",
		"overlays/staging/kustomization.yaml:7 medium cert-manager-certificate-key-quantum-vulnerable ECDSA P-256",
	})
	na := notAssessed(rep)
	for _, want := range []string{
		"overlays/prod/kustomization.yaml:6 remote kustomize resource https://github.com/example-invalid/manifests//tls?ref=v1.0.0 is not fetched",
		"overlays/prod/kustomization.yaml:17 patchesJson6902 is not applied without kustomize",
	} {
		if !strings.Contains(na, want) {
			t.Errorf("not assessed lacks %q:\n%s", want, na)
		}
	}
}

func TestKustomizeBuild(t *testing.T) {
	_, errK := exec.LookPath("kustomize")
	_, errC := exec.LookPath("kubectl")
	if errK != nil && errC != nil {
		t.Skip("neither kustomize nor kubectl is on PATH")
	}
	rep, err := ScanWith(fixtures+"/kustomize", Options{Render: true})
	if err != nil {
		t.Fatal(err)
	}
	g := strings.Join(got(rep), "\n")
	// The staging overlay renders: its patched Certificate is reported against
	// the kustomization with no line, and the base Certificate it repeats is
	// not reported twice.
	if !strings.Contains(g, "overlays/staging/kustomization.yaml:0 medium cert-manager-certificate-key-quantum-vulnerable ECDSA P-256") {
		t.Fatalf("rendered staging finding missing:\n%s", g)
	}
	if strings.Count(g, "RSA-2048") != 1 {
		t.Fatalf("base Certificate reported more than once:\n%s", g)
	}
	// The prod overlay needs a remote resource, so the build fails and the
	// built-in parser takes over.
	if !strings.Contains(notAssessed(rep), "overlays/prod/kustomization.yaml:0 kustomize build failed") {
		t.Fatalf("missing the fallback note:\n%s", notAssessed(rep))
	}
}
