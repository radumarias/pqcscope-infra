// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package targets

import (
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-common/finding"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

func TestLoadConfirmed(t *testing.T) {
	ok := []byte("targets:\n" +
		"  - {protocol: tls, host: api.example.com, port: 443, confirmed: true}\n" +
		"  - {protocol: ssh, host: 192.0.2.10, confirmed: true}\n" +
		"  - {protocol: tls, host: staging.example.com, confirmed: false}\n" +
		"  - {protocol: tls, host: other.example.com}\n")
	got, unconfirmed, err := LoadConfirmed(ok)
	if err != nil || len(got) != 2 || unconfirmed != 2 || got[1].Port != 22 {
		t.Fatalf("got %+v, unconfirmed %d, err %v", got, unconfirmed, err)
	}
	for _, bad := range []string{
		"targets:\n  - {protocol: tls, host: '*.example.com', confirmed: true}\n",
		"targets:\n  - {protocol: tls, host: 10.0.0.0/8, confirmed: true}\n",
		"targets:\n  - {protocol: tls, host: 10.0.0.1-10.0.0.9, confirmed: true}\n",
		"targets:\n  - {protocol: tls, host: '0.0.0.0', confirmed: true}\n",
		"targets:\n  - {protocol: tls, host: 'a.example.com,b.example.com', confirmed: true}\n",
		"targets:\n  - {protocol: udp, host: a.example.com, confirmed: true}\n",
		"targets:\n  - {protocol: tls, host: a.example.com, port: 70000, confirmed: true}\n",
		// A wildcard rejects the file even when unconfirmed.
		"targets:\n  - {protocol: tls, host: '*.example.com'}\n",
		"targets:\n  - {protocol: tls, host: a.example.com, cidr: x}\n",
	} {
		if _, _, err := LoadConfirmed([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParseTarget(t *testing.T) {
	tg, err := ParseTarget("tls://127.0.0.1:8443?sni=api.example.com")
	if err != nil || tg.Port != 8443 || tg.SNI != "api.example.com" || !tg.Confirmed {
		t.Fatalf("%+v %v", tg, err)
	}
	if tg, err := ParseTarget("ssh://[::1]"); err != nil || tg.Port != 22 || tg.Host != "::1" {
		t.Fatalf("%+v %v", tg, err)
	}
	for _, bad := range []string{"api.example.com", "http://a.example.com", "tls://*.example.com", "tls://10.0.0.0%2F8",
		"tls://user@a.example.com", "ssh://a.example.com?sni=x", "tls://a.example.com/path"} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestFinalize(t *testing.T) {
	ev := func(f string, l int) []Evidence {
		return []Evidence{{File: f, Line: l, Extractor: "nginx", Directive: "listen"}}
	}
	cands := []Candidate{
		{Protocol: "tls", Host: "API.example.com.", Port: 443, SNI: "api.example.com", Evidence: ev("nginx.conf", 3), Scope: []Range{{1, 10}}},
		{Protocol: "tls", Host: "api.example.com", Port: 443, SNI: "api.example.com", Evidence: ev("other.conf", 5)},
		{Protocol: "tls", Host: "*.example.com", Port: 443, SNI: "*.example.com", Evidence: ev("nginx.conf", 20)},
		{Protocol: "tls", Host: "10.1.2.3", Port: 443, Evidence: ev("nginx.conf", 30)},
		{Protocol: "tls", Host: "shop.example.com", Port: 443, Evidence: ev("testdata/nginx.conf", 3)},
		{Protocol: "ssh", Host: "", Port: 2222, Evidence: ev("sshd_config", 1), Flags: []string{FlagBindAny}},
	}
	res := []result.Result{{RuleID: "nginx-x", Finding: finding.Finding{File: "nginx.conf", Line: 7}}, {RuleID: "nginx-y", Finding: finding.Finding{File: "nginx.conf", Line: 40}}}
	out := Finalize(cands, res)
	if len(out) != 5 {
		t.Fatalf("got %d candidates: %+v", len(out), out)
	}
	first := out[0]
	if first.Host != "api.example.com" || first.Confidence != "high" || len(first.Evidence) != 2 ||
		strings.Join(first.FindingIDs, ",") != "nginx-x@nginx.conf:7" || first.DedupeKey != "tls|api.example.com|443|api.example.com" {
		t.Errorf("first = %+v", first)
	}
	h, m, l := Counts(out)
	if h != 1 || m != 0 || l != 4 {
		t.Errorf("counts = %d/%d/%d", h, m, l)
	}
	b, err := MarshalCandidates(out)
	if err != nil || !strings.Contains(string(b), "dedupeKey: tls|api.example.com|443|api.example.com") || strings.Contains(string(b), "scope:") {
		t.Errorf("yaml = %s, %v", b, err)
	}
}
