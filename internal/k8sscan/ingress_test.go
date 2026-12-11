// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package k8sscan

import (
	"strings"
	"testing"
)

func TestGatewayAPIFixtures(t *testing.T) {
	rep := scanDir(t, "gateway-api")
	expect(t, rep, []string{
		"gateway.yaml:45 high cert-not-after-2035 ECDSA P-256",
		"gateway.yaml:45 critical k8s-tls-secret-ecdsa-p256-ca ECDSA P-256",
	})
	na := notAssessed(rep)
	for _, want := range []string{
		"gateway.yaml:17 Gateway infra/web uses the certificate in Secret web-cert",
		"gateway.yaml:37 BackendTLSPolicy infra/backend trusts CA certificates in ConfigMap ca-from-elsewhere",
	} {
		if !strings.Contains(na, want) {
			t.Errorf("not assessed lacks %q:\n%s", want, na)
		}
	}
}

func TestIstioFixtures(t *testing.T) {
	rep := scanDir(t, "istio")
	// The second Gateway server (TLS 1.3, ECDHE) and the mesh ConfigMap with
	// the hybrid first are silent.
	expect(t, rep, []string{
		"gateway.yaml:16 high istio-tls-max-protocol-below-tls13 TLS 1.2 or lower",
		"gateway.yaml:17 medium istio-tls-cipher-suites-static-rsa RSA key transport",
		"gateway.yaml:45 high istio-ecdh-curves-classical-only X25519",
	})
	if !strings.Contains(notAssessed(rep), "gateway.yaml:36 DestinationRule istio-system/upstream uses the certificate in Secret upstream-client-cert") {
		t.Errorf("not assessed:\n%s", notAssessed(rep))
	}
}

func TestTraefikFixtures(t *testing.T) {
	rep := scanDir(t, "traefik")
	expect(t, rep, []string{
		"tlsoptions.yaml:9 high traefik-tls-max-version-below-tls13 TLS 1.2 or lower",
		"tlsoptions.yaml:10 high traefik-curve-preferences-classical-only P-256",
		"tlsoptions.yaml:13 medium traefik-cipher-suites-static-rsa RSA key transport",
	})
	if !strings.Contains(notAssessed(rep), "tlsoptions.yaml:40 IngressRoute web/app uses the certificate in Secret app-traefik-cert") {
		t.Errorf("not assessed:\n%s", notAssessed(rep))
	}
}
