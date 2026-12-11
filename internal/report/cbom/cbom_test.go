// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/radumarias/pqcscope-infra/internal/certscan"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/scan"
)

const (
	testdata = "../../../testdata"
	golden   = testdata + "/golden/certs-and-config.cdx.json"
	cdxBase  = "http://cyclonedx.org/schema/"
)

var fixedMeta = Meta{
	ToolName:    "pqcscope-infra",
	ToolVersion: "test",
	Target:      "testdata",
	Timestamp:   time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC),
	Serial:      "urn:uuid:00000000-0000-4000-8000-000000000000",
}

// validate checks a document against the official CycloneDX 1.7 JSON schema.
func validate(t *testing.T, doc []byte) error {
	t.Helper()
	c := jsonschema.NewCompiler()
	for _, name := range []string{"bom-1.7.schema.json", "spdx.schema.json", "jsf-0.82.schema.json", "cryptography-defs.schema.json"} {
		raw, err := os.ReadFile(filepath.Join(testdata, "schemas", name))
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(cdxBase+name, v); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(cdxBase + "bom-1.7.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return err
	}
	return s.Validate(v)
}

func scanTree(t *testing.T, dir string) ([]result.Result, certscan.Report) {
	t.Helper()
	cfg, _, err := scan.Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := certscan.Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, certs
}

func render(t *testing.T, dir string) []byte {
	t.Helper()
	cfg, certs := scanTree(t, dir)
	b, err := Render(fixedMeta, cfg, certs)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

type doc struct {
	Metadata struct {
		Properties []property `json:"properties"`
	} `json:"metadata"`
	Components []struct {
		BOMRef           string `json:"bom-ref"`
		Name             string `json:"name"`
		Evidence         *evidence
		CryptoProperties struct {
			AssetType             string `json:"assetType"`
			OID                   string `json:"oid"`
			AlgorithmProperties   map[string]any
			CertificateProperties map[string]any
		} `json:"cryptoProperties"`
		Properties []property `json:"properties"`
	} `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

func parse(t *testing.T, b []byte) doc {
	t.Helper()
	var d doc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestGolden renders the whole fixture tree (nginx, sshd and certificates).
// Regenerate with: UPDATE_GOLDEN=1 go test ./internal/report/cbom
func TestGolden(t *testing.T) {
	got := render(t, testdata)
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	// Git may check the golden file out with CRLF line endings on Windows.
	norm := func(b []byte) string { return strings.ReplaceAll(string(b), "\r\n", "\n") }
	if norm(got) != norm(want) {
		t.Fatalf("CBOM differs from %s; run UPDATE_GOLDEN=1 go test ./internal/report/cbom\n--- got ---\n%s", golden, got)
	}
}

// TestValidatesAgainstCycloneDX17Schema checks the golden document and a few
// smaller trees against the official schema.
func TestValidatesAgainstCycloneDX17Schema(t *testing.T) {
	for name, dir := range map[string]string{
		"all fixtures": testdata,
		"certs":        testdata + "/certs",
		"nginx":        testdata + "/nginx",
		"ssh":          testdata + "/ssh",
		"empty":        t.TempDir(),
	} {
		if err := validate(t, render(t, dir)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The validator must reject a document that breaks the schema, so a passing
// run means something.
func TestValidatorRejectsBadDocument(t *testing.T) {
	good := render(t, testdata+"/certs")
	bad := strings.Replace(string(good), `"assetType": "certificate"`, `"assetType": "cert"`, 1)
	if bad == string(good) {
		t.Fatal("test setup: nothing replaced")
	}
	if err := validate(t, []byte(bad)); err == nil {
		t.Fatal("schema accepted an unknown assetType")
	}
	deprecated := strings.Replace(string(good), `"certificateFormat": "X.509"`, `"certificateFormat": "X.509", "bogusField": 1`, 1)
	if err := validate(t, []byte(deprecated)); err == nil {
		t.Fatal("schema accepted an unknown certificateProperties field")
	}
}

func TestP256RootCertificate(t *testing.T) {
	d := parse(t, render(t, testdata+"/certs"))
	var found bool
	for _, c := range d.Components {
		if c.CryptoProperties.AssetType != "certificate" || c.Evidence.Occurrences[0].Location != "p256-root-ca.pem" {
			continue
		}
		found = true
		if c.Evidence.Occurrences[0].Line != 1 {
			t.Errorf("line = %d", c.Evidence.Occurrences[0].Line)
		}
		cp := c.CryptoProperties.CertificateProperties
		for k, want := range map[string]any{
			"subjectName":              "CN=pqcscope test P-256 Root CA,O=pqcscope test fixture",
			"issuerName":               "CN=pqcscope test P-256 Root CA,O=pqcscope test fixture",
			"certificateFormat":        "X.509",
			"certificateFileExtension": "pem",
		} {
			if cp[k] != want {
				t.Errorf("%s = %v, want %v", k, cp[k], want)
			}
		}
		for _, k := range []string{"notValidBefore", "notValidAfter", "serialNumber", "fingerprint", "certificateExtensions", "relatedCryptographicAssets"} {
			if cp[k] == nil {
				t.Errorf("certificateProperties.%s missing", k)
			}
		}
		for _, k := range []string{"signatureAlgorithmRef", "subjectPublicKeyRef", "certificateExtension"} {
			if _, ok := cp[k]; ok {
				t.Errorf("deprecated %s must not be written", k)
			}
		}
		if !hasProp(c.Properties, "pqcscope:rule", "cert-ecdsa-p256-ca") || !hasProp(c.Properties, "pqcscope:severity", "critical") ||
			!hasProp(c.Properties, "pqcscope:isCA", "true") {
			t.Errorf("properties: %v", c.Properties)
		}
	}
	if !found {
		t.Fatal("no certificate component for p256-root-ca.pem")
	}
}

// The P-256 root links to an ECDSA P-256 key algorithm (curve OID) and to
// ecdsa-with-SHA256, both classical, so nistQuantumSecurityLevel is 0.
func TestAlgorithmComponents(t *testing.T) {
	d := parse(t, render(t, testdata+"/certs"))
	want := map[string]string{
		"1.2.840.10045.3.1.7": "ECDSA P-256",
		"1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
	}
	for _, c := range d.Components {
		if c.CryptoProperties.AssetType != "algorithm" {
			continue
		}
		name, ok := want[c.CryptoProperties.OID]
		if !ok {
			continue
		}
		delete(want, c.CryptoProperties.OID)
		if c.Name != name {
			t.Errorf("%s named %q, want %q", c.CryptoProperties.OID, c.Name, name)
		}
		if lvl, ok := c.CryptoProperties.AlgorithmProperties["nistQuantumSecurityLevel"]; !ok || lvl != float64(0) {
			t.Errorf("%s nistQuantumSecurityLevel = %v", name, lvl)
		}
		if len(c.Evidence.Occurrences) == 0 {
			t.Errorf("%s has no evidence", name)
		}
		if name == "ECDSA P-256" && c.CryptoProperties.AlgorithmProperties["ellipticCurve"] != "secg/secp256r1" {
			t.Errorf("ellipticCurve = %v", c.CryptoProperties.AlgorithmProperties["ellipticCurve"])
		}
	}
	if len(want) != 0 {
		t.Errorf("missing algorithm components: %v", want)
	}
}

func TestPQCLevels(t *testing.T) {
	d := parse(t, render(t, testdata+"/certs"))
	levels := map[string]float64{}
	for _, c := range d.Components {
		if lvl, ok := c.CryptoProperties.AlgorithmProperties["nistQuantumSecurityLevel"].(float64); ok && strings.HasPrefix(c.Name, "ML-") {
			levels[c.Name] = lvl
		}
	}
	if len(levels) == 0 {
		t.Skip("no PQC fixture in the tree")
	}
	for name, lvl := range levels {
		if lvl == 0 {
			t.Errorf("%s must not be level 0", name)
		}
	}
}

// Every ref resolves, bom-refs are unique, and each finding on a config file
// or certificate shows up.
func TestReferencesAndCoverage(t *testing.T) {
	cfg, certs := scanTree(t, testdata)
	d := parse(t, render(t, testdata))
	refs := map[string]bool{}
	for _, c := range d.Components {
		if refs[c.BOMRef] {
			t.Errorf("duplicate bom-ref %s", c.BOMRef)
		}
		refs[c.BOMRef] = true
	}
	for _, dep := range d.Dependencies {
		if !refs[dep.Ref] {
			t.Errorf("dependency from unknown ref %s", dep.Ref)
		}
		for _, to := range dep.DependsOn {
			if !refs[to] {
				t.Errorf("%s depends on unknown ref %s", dep.Ref, to)
			}
		}
	}
	rules := map[string]int{}
	for _, c := range d.Components {
		for _, p := range c.Properties {
			if p.Name == "pqcscope:rule" {
				rules[p.Value]++
			}
		}
	}
	for _, f := range append(append([]result.Result{}, cfg...), certs.Results...) {
		if rules[f.RuleID] == 0 {
			t.Errorf("finding %s at %s:%d is not in the CBOM", f.RuleID, f.File, f.Line)
		}
	}
	// Every certificate item is a certificate component.
	var certItems, certComps int
	for _, it := range certs.Items {
		if it.Kind == certscan.KindCertificate {
			certItems++
		}
	}
	for _, c := range d.Components {
		if c.CryptoProperties.AssetType == "certificate" {
			certComps++
		}
	}
	if certItems == 0 || certItems != certComps {
		t.Errorf("%d certificate items, %d certificate components", certItems, certComps)
	}
}

// Config findings follow the main pqcscope writer: crypto-N-<rule> bom-refs,
// an OID, pqcscope:* properties, and an occurrence with file and line.
func TestConfigFindingsLikeMain(t *testing.T) {
	d := parse(t, render(t, testdata+"/nginx"))
	re := regexp.MustCompile(`^crypto-\d+-nginx-ssl-ecdh-curve-`)
	var n int
	for _, c := range d.Components {
		if !re.MatchString(c.BOMRef) {
			continue
		}
		n++
		// classical-only findings name a classical group with an OID; a
		// removed hybrid group has no OID, and the field is simply omitted.
		if c.CryptoProperties.AssetType != "algorithm" || (strings.HasSuffix(c.BOMRef, "classical-only") && c.CryptoProperties.OID == "") {
			t.Errorf("%s: %+v", c.BOMRef, c.CryptoProperties)
		}
		if len(c.Evidence.Occurrences) != 1 || c.Evidence.Occurrences[0].Line < 1 || c.Evidence.Occurrences[0].Location == "" {
			t.Errorf("%s evidence: %+v", c.BOMRef, c.Evidence)
		}
		if !hasProp(c.Properties, "pqcscope:category", "hybrid-disabled") {
			t.Errorf("%s properties: %v", c.BOMRef, c.Properties)
		}
	}
	if n == 0 {
		t.Fatal("no nginx components")
	}
}

// Committed private keys appear as related-crypto-material with no key value.
func TestPrivateKeysCarryNoKeyMaterial(t *testing.T) {
	out := render(t, testdata+"/certs")
	if bytes.Contains(out, []byte("PRIVATE KEY")) || bytes.Contains(out, []byte(`"value": "MII`)) {
		t.Error("CBOM contains key material")
	}
	var found bool
	for _, c := range parse(t, out).Components {
		if c.CryptoProperties.AssetType == "related-crypto-material" && strings.HasPrefix(c.Name, "Private key") {
			found = true
		}
	}
	if !found {
		t.Error("no private-key component")
	}
}

func TestDeterministic(t *testing.T) {
	if !bytes.Equal(render(t, testdata), render(t, testdata)) {
		t.Fatal("two renders differ")
	}
}

func TestRandomSerialIsUUIDURN(t *testing.T) {
	cfg, certs := scanTree(t, testdata+"/certs")
	b, err := Render(Meta{}, cfg, certs)
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(t, b); err != nil {
		t.Fatal(err)
	}
}

func hasProp(ps []property, name, value string) bool {
	for _, p := range ps {
		if p.Name == name && p.Value == value {
			return true
		}
	}
	return false
}
