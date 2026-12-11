// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import (
	"strings"
	"testing"
)

func TestPolicyTable(t *testing.T) {
	if PolicyCount() != 48 {
		t.Fatalf("policy count %d; update this test only after re-reading the AWS pages", PolicyCount())
	}
	seen := map[string]bool{}
	for _, p := range policies {
		if seen[p.Name] {
			t.Errorf("duplicate %s", p.Name)
		}
		seen[p.Name] = true
		if !IsELBPolicyName(p.Name) {
			t.Errorf("bad name %s", p.Name)
		}
		// The documented naming convention and the documented group table agree
		// for every policy: PQ in the name if and only if an ML-KEM group.
		if hasPQName := strings.Contains(p.Name, "-PQ-"); hasPQName != p.PQ() {
			t.Errorf("%s: PQ in name = %v but groups %v", p.Name, hasPQName, p.Groups)
		}
	}
}

func TestRecommendedPoliciesArePQ(t *testing.T) {
	for _, n := range []string{RecommendedPQPolicy, RecommendedFIPSPQPolicy} {
		p, known, pq := PolicyFor(n)
		if !known || !pq || p.BackendOnly {
			t.Errorf("%s: known=%v pq=%v backendOnly=%v", n, known, pq, p.BackendOnly)
		}
	}
	if _, known, pq := PolicyFor(DefaultPolicy); !known || pq {
		t.Errorf("default policy: known=%v pq=%v", known, pq)
	}
}

func TestPolicyForUnknown(t *testing.T) {
	if _, known, pq := PolicyFor("ELBSecurityPolicy-TLS13-1-9-PQ-2030-01"); known || !pq {
		t.Errorf("unknown PQ-named policy: known=%v pq=%v", known, pq)
	}
	if _, known, pq := PolicyFor("ELBSecurityPolicy-Custom-2030"); known || pq {
		t.Errorf("unknown classical-named policy: known=%v pq=%v", known, pq)
	}
}

func TestBackendOnlyPolicy(t *testing.T) {
	p, known, pq := PolicyFor("ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07")
	if !known || !pq || !p.BackendOnly {
		t.Fatalf("known=%v pq=%v backendOnly=%v", known, pq, p.BackendOnly)
	}
}
