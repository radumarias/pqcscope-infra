// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan"
)

const fixtures = "../../testdata"

func scanFixtures(t *testing.T) ([]result.Result, scan.Stats) {
	t.Helper()
	rs, stats, err := scan.Scan(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	return rs, stats
}

// TestTextGolden compares the text report for the fixture tree with a golden
// file. Regenerate with: UPDATE_GOLDEN=1 go test ./internal/report
func TestTextGolden(t *testing.T) {
	rs, stats := scanFixtures(t)
	got := string(Text(rs, stats))
	const golden = fixtures + "/golden/scan.txt"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	norm := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	if norm(got) != norm(string(want)) {
		t.Fatalf("text report differs from %s; run UPDATE_GOLDEN=1 go test ./internal/report\n--- got ---\n%s", golden, got)
	}
}

func TestTextEmpty(t *testing.T) {
	got := string(Text(nil, scan.Stats{}))
	if got != "0 findings; 0 files analyzed\n" {
		t.Fatalf("%q", got)
	}
}

func TestTextShowsSkips(t *testing.T) {
	got := string(Text(nil, scan.Stats{TooLarge: 2, Binary: 1, Truncated: true}))
	if !strings.Contains(got, "2 too large, 1 binary") || !strings.Contains(got, "walk stopped") {
		t.Fatalf("%q", got)
	}
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, b)
	}
	return doc
}

func TestSARIFStructure(t *testing.T) {
	rs, _ := scanFixtures(t)
	b, err := SARIF(rs)
	if err != nil {
		t.Fatal(err)
	}
	doc := decode(t, b)
	if doc["version"] != "2.1.0" || !strings.Contains(doc["$schema"].(string), "sarif-2.1.0") {
		t.Fatalf("header: %v %v", doc["version"], doc["$schema"])
	}
	runs := doc["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("runs = %d", len(runs))
	}
	run := runs[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	if driver["name"] != "pqcscope-infra" {
		t.Fatalf("driver name = %v", driver["name"])
	}
	drules := driver["rules"].([]any)
	if len(drules) != len(rules.All()) {
		t.Fatalf("rules = %d, want %d", len(drules), len(rules.All()))
	}
	// Config rules are high, except the week 5 medium ones (IKEv1, WireGuard PSK).
	sevOf := map[string]string{}
	for _, r := range rules.All() {
		sevOf[r.ID] = r.Severity
	}
	wantScore := map[string]string{"high": "8.0", "medium": "5.5", "low": "2.0"}
	wantLevel := map[string]string{"high": "error", "medium": "warning", "low": "note"}
	for _, r := range drules {
		m := r.(map[string]any)
		props := m["properties"].(map[string]any)
		if props["security-severity"] != wantScore[sevOf[m["id"].(string)]] {
			t.Errorf("rule %v security-severity = %v", m["id"], props["security-severity"])
		}
		if !strings.Contains(m["help"].(map[string]any)["text"].(string), "http") {
			t.Errorf("rule %v help has no source", m["id"])
		}
	}
	results := run["results"].([]any)
	if len(results) != len(rs) {
		t.Fatalf("results = %d, want %d", len(results), len(rs))
	}
	for _, r := range results {
		m := r.(map[string]any)
		idx := int(m["ruleIndex"].(float64))
		if drules[idx].(map[string]any)["id"] != m["ruleId"] {
			t.Errorf("ruleIndex %d does not point at %v", idx, m["ruleId"])
		}
		if m["level"] != wantLevel[sevOf[m["ruleId"].(string)]] {
			t.Errorf("level = %v", m["level"])
		}
		loc := m["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
		art := loc["artifactLocation"].(map[string]any)
		if art["uriBaseId"] != "%SRCROOT%" || strings.Contains(art["uri"].(string), "\\") {
			t.Errorf("artifact location = %v", art)
		}
		if loc["region"].(map[string]any)["startLine"].(float64) < 1 {
			t.Errorf("bad region %v", loc["region"])
		}
		fp := m["partialFingerprints"].(map[string]any)["pqcscopeInfra/v1"].(string)
		if len(fp) != 32 {
			t.Errorf("fingerprint %q", fp)
		}
	}
}

func TestSARIFEmptyHasEmptyResultsArray(t *testing.T) {
	b, err := SARIF(nil)
	if err != nil {
		t.Fatal(err)
	}
	run := decode(t, b)["runs"].([]any)[0].(map[string]any)
	if r, ok := run["results"].([]any); !ok || len(r) != 0 {
		t.Fatalf("results = %v", run["results"])
	}
}

func TestSARIFDeterministicAndFingerprintIgnoresLine(t *testing.T) {
	rs, _ := scanFixtures(t)
	a, _ := SARIF(rs)
	b, _ := SARIF(rs)
	if string(a) != string(b) {
		t.Fatal("SARIF output is not deterministic")
	}
	moved := make([]result.Result, len(rs))
	copy(moved, rs)
	moved[0].Line += 100
	if fingerprint(moved[0]) != fingerprint(rs[0]) {
		t.Fatal("fingerprint changes with the line number")
	}
	moved[0].Message += " changed"
	if fingerprint(moved[0]) == fingerprint(rs[0]) {
		t.Fatal("fingerprint ignores the offending value")
	}
}

func TestSARIFEscapesURIAndOmitsUnknownLine(t *testing.T) {
	var r result.Result
	r.RuleID = rules.NginxClassicalOnly
	r.File = "dir with space/a#b.conf"
	r.Severity = "high"
	b, err := SARIF([]result.Result{r})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "dir%20with%20space/a%23b.conf") {
		t.Fatalf("uri not escaped:\n%s", s)
	}
	if strings.Contains(s, "startLine") {
		t.Fatal("region emitted for unknown line")
	}
}

func TestTextWithCertsCountsCertificateFiles(t *testing.T) {
	got := string(TextWithCerts(nil, scan.Stats{}, 3))
	if got != "0 findings; 0 config files and 3 certificate/key files analyzed\n" {
		t.Fatalf("%q", got)
	}
	got = string(TextWithCerts(nil, scan.Stats{FilesAnalyzed: 2}, 0))
	if got != "0 findings; 2 files analyzed\n" {
		t.Fatalf("config-only wording changed: %q", got)
	}
}
