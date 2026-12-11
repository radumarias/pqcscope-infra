// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/result"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const fixtures = "../../testdata/terraform"

func scanFixtures(t *testing.T, sub string) *Report {
	t.Helper()
	rep, err := Scan(filepath.Join(fixtures, sub))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("../../testdata/golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/tfscan -update)", err)
	}
	// Git may check the golden files out with CRLF line endings on Windows.
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Fatalf("%s differs from the golden file; run go test ./internal/tfscan -update and review the diff\n--- got ---\n%s", name, got)
	}
}

func TestGoldenText(t *testing.T) {
	golden(t, "terraform.txt", Text(scanFixtures(t, "")))
}

func TestGoldenSARIF(t *testing.T) {
	b, err := SARIF(scanFixtures(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "terraform.sarif.json", b)
}

func TestDeterministic(t *testing.T) {
	a := Text(scanFixtures(t, ""))
	b := Text(scanFixtures(t, ""))
	if !bytes.Equal(a, b) {
		t.Fatal("two scans of the same tree gave different text")
	}
}

// findings returns "rule severity" by resource-and-line key "file:line".
func findings(rep *Report) map[string]string {
	m := map[string]string{}
	for _, r := range rep.Results {
		m[r.File+":"+itoa(r.Line)] = r.RuleID + " " + r.Severity
	}
	return m
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// The three acceptance cases of the week-2 plan: the 2016-08 default, a Res-PQ
// policy, and an RSA tls_private_key.
func TestAcceptanceCases(t *testing.T) {
	lb := findings(scanFixtures(t, "lb"))
	if got := lb["listeners.tf:5"]; got != RuleLBPolicyUnset+" high" {
		t.Errorf("default policy: %q", got)
	}
	if got := lb["listeners.tf:22"]; got != RuleLBPolicyClassical+" high" {
		t.Errorf("explicit 2016-08: %q", got)
	}
	if got := lb["listeners.tf:50"]; got != RuleLBPolicyPQ+" info" {
		t.Errorf("Res-PQ: %q", got)
	}
	tls := findings(scanFixtures(t, "tls"))
	if got := tls["keys.tf:5"]; got != RuleTLSKeyQV+" medium" {
		t.Errorf("RSA tls_private_key: %q", got)
	}
}

func TestSeverities(t *testing.T) {
	cases := []struct {
		sub, at, want string
	}{
		{"lb", "listeners.tf:36", RuleLBPolicyClassical + " high"}, // TLS 1.3 without PQ
		{"lb", "listeners.tf:64", RuleLBPolicyPQ + " info"},        // aws_alb_listener alias, FIPS PQ
		{"lb", "listeners.tf:78", RuleLBPolicyClassical + " high"}, // FIPS without PQ
		{"lb", "listeners.tf:92", RuleLBPolicyClassical + " high"}, // NLB TLS listener
		{"lb", "variables.tf:21", RuleLBPolicyClassical + " high"}, // var default
		{"lb", "variables.tf:28", RuleLBPolicyPQ + " info"},        // local
		{"acm", "certs.tf:6", RuleACMKeyQV + " medium"},
		{"acm", "certs.tf:18", RuleACMKeyQV + " medium"},
		{"acm", "certs.tf:31", RuleACMKeyWeakRSA + " high"},
		{"tls", "keys.tf:15", RuleTLSKeyWeakRSA + " high"},
		{"tls", "keys.tf:21", RuleTLSKeyQV + " medium"},
		{"tls", "keys.tf:40", RuleTLSCertP256CA + " critical"},
		{"tls", "keys.tf:52", RuleTLSCertQV + " medium"}, // P-384 root is not the P-256 rule
		{"tls", "keys.tf:64", RuleTLSCertQV + " medium"},
		{"tls", "keys.tf:74", RuleTLSCertQV + " medium"},
		{"module", "alb.tf:23", RuleLBPolicyClassical + " high"},
		{"module", "alb.tf:29", RuleLBPolicyPQ + " info"},
	}
	cache := map[string]map[string]string{}
	for _, c := range cases {
		m, ok := cache[c.sub]
		if !ok {
			m = findings(scanFixtures(t, c.sub))
			cache[c.sub] = m
		}
		if got := m[c.at]; got != c.want {
			t.Errorf("%s %s: got %q, want %q", c.sub, c.at, got, c.want)
		}
	}
}

func TestNegativeHasNoFindings(t *testing.T) {
	rep := scanFixtures(t, "negative")
	if len(rep.Results) != 0 {
		t.Fatalf("unexpected findings: %+v", rep.Results)
	}
}

func TestNotAssessed(t *testing.T) {
	rep := scanFixtures(t, "")
	var reasons []string
	for _, n := range rep.NotAssessed {
		reasons = append(reasons, n.Path+": "+n.Reason)
	}
	all := strings.Join(reasons, "\n")
	for _, want := range []string{
		"edge/broken.tf: not valid Terraform syntax",
		"edge/json.tf.json: Terraform JSON syntax",
		"lb/variables.tf: aws_lb_listener.var_without_default: ssl_policy is not a literal",
		"lb/variables.tf: aws_lb_listener.function_call: ssl_policy is not a literal",
		"acm/certs.tf: aws_acm_certificate.from_unknown_var: key_algorithm is not a literal",
		"tls/keys.tf: tls_cert_request.from_file: private_key_pem is not a tls_private_key",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("not-assessed list lacks %q:\n%s", want, all)
		}
	}
}

func TestSingleFileRoot(t *testing.T) {
	rep, err := Scan(filepath.Join(fixtures, "lb", "listeners.tf"))
	if err != nil {
		t.Fatal(err)
	}
	if rep.FilesScanned != 1 || len(rep.Results) == 0 {
		t.Fatalf("files=%d results=%d", rep.FilesScanned, len(rep.Results))
	}
	if rep.Results[0].File != "listeners.tf" {
		t.Fatalf("path %q", rep.Results[0].File)
	}
}

func TestSkipsDotTerraformAndGit(t *testing.T) {
	dir := t.TempDir()
	body := []byte(`resource "aws_lb_listener" "x" {
  protocol = "HTTPS"
}
`)
	for _, d := range []string{".terraform/modules/m", ".git/x", "node_modules/y", "real"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "main.tf"), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 1 || rep.Results[0].File != "real/main.tf" {
		t.Fatalf("results: %+v", rep.Results)
	}
}

func TestSymlinkNotFollowed(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "main.tf"), []byte("resource \"aws_lb_listener\" \"x\" {\n protocol = \"HTTPS\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "main.tf"), filepath.Join(dir, "link.tf")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	rep, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Results) != 0 || rep.FilesScanned != 0 {
		t.Fatalf("symlink was followed: %+v", rep)
	}
}

func TestFileLimit(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a.tf", "b.tf", "c.tf"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("# empty\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := maxFiles
	maxFiles = 2
	defer func() { maxFiles = old }()
	rep, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.NotAssessed) == 0 || !strings.Contains(rep.NotAssessed[0].Reason, "walk stopped") {
		t.Fatalf("no cut-off note: %+v", rep.NotAssessed)
	}
}

func TestSARIFShape(t *testing.T) {
	b, err := SARIF(scanFixtures(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
			} `json:"results"`
			Invocations []struct {
				Notifications []any `json:"toolExecutionNotifications"`
			} `json:"invocations"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("version %q runs %d", log.Version, len(log.Runs))
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != len(Rules()) {
		t.Fatalf("rules %d", len(run.Tool.Driver.Rules))
	}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", r.RuleIndex, r.RuleID)
		}
	}
	for _, r := range run.Tool.Driver.Rules {
		srcs, _ := r.Properties["sources"].([]any)
		if len(srcs) == 0 {
			t.Errorf("rule %s has no sources", r.ID)
		}
	}
	if len(run.Invocations) != 1 || len(run.Invocations[0].Notifications) == 0 {
		t.Fatal("not-assessed items are missing from toolExecutionNotifications")
	}
}

func TestRulesHaveSourcesAndKnownSeverity(t *testing.T) {
	for _, r := range Rules() {
		if len(r.Sources) == 0 || r.Title == "" || r.Description == "" {
			t.Errorf("rule %s is incomplete", r.ID)
		}
		if result.SeverityRank(r.Severity) < 0 {
			t.Errorf("rule %s severity %q", r.ID, r.Severity)
		}
	}
}

// Result severity must match the rule catalogue unless a detector overrides it
// on purpose (none does today).
func TestResultSeverityMatchesRule(t *testing.T) {
	for _, r := range scanFixtures(t, "").Results {
		if want := ruleByID(r.RuleID).Severity; r.Severity != want {
			t.Errorf("%s:%d %s severity %s, rule says %s", r.File, r.Line, r.RuleID, r.Severity, want)
		}
		if err := r.Finding.Validate(); err != nil {
			t.Errorf("%s:%d: %v", r.File, r.Line, err)
		}
	}
}
