// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScanKubernetesText(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", fixtures+"/cert-manager")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"certificates.yaml:13: CRITICAL [cert-manager-ca-ecdsa-p256]",
		"certificates.yaml:50: MEDIUM [cert-manager-certificate-key-quantum-vulnerable]",
		"Kubernetes, Helm and cert-manager files scanned: 2",
		"Not assessed (Kubernetes, Helm, cert-manager):",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestScanKubernetesFailOn(t *testing.T) {
	t.Parallel()
	if got := exitCode(func() error { _, err := run(t, "scan", fixtures+"/cert-manager", "--fail-on", "critical"); return err }()); got != 2 {
		t.Errorf("cert-manager --fail-on critical: exit %d, want 2", got)
	}
	if got := exitCode(func() error {
		_, err := run(t, "scan", fixtures+"/kubernetes/negative", "--fail-on", "info")
		return err
	}()); got != 0 {
		t.Errorf("negative --fail-on info: exit %d, want 0", got)
	}
}

func TestScanKubernetesSARIFAndCBOM(t *testing.T) {
	t.Parallel()
	out, err := run(t, "scan", fixtures+"/kubernetes", "--format", "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = true
	}
	for _, r := range doc.Runs[0].Results {
		if !rules[r.RuleID] {
			t.Errorf("result rule %s is not in the rule table", r.RuleID)
		}
	}
	if !rules["k8s-tls-secret-private-key-committed"] {
		t.Error("Kubernetes rules missing from the SARIF rule table")
	}
	cbom, err := run(t, "scan", fixtures+"/kubernetes", "--format", "cbom")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cbom, "ingress-nginx-ssl-ecdh-curve-classical-only") {
		t.Fatalf("CBOM lacks the Kubernetes findings: %.300s", cbom)
	}
}
