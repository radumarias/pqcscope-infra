// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package cbom writes a CycloneDX 1.7 CBOM (JSON) for a pqcscope-infra scan.
//
// The document follows the conventions of the main pqcscope CBOM writer
// (internal/report/cbom in github.com/radumarias/pqcscope): a random RFC 4122
// serial number, metadata.tools and metadata.component, one
// "cryptographic-asset" component per config finding with a "crypto-N-<rule>"
// bom-ref, "pqcscope:*" properties, and the algorithm OID.
//
// One deliberate difference: the main writer refuses a finding that has no
// OID. Here a config finding without one (a hybrid group such as
// mlkem768x25519-sha256 has a protocol name, not an OID) is still written,
// with cryptoProperties.oid omitted, because "oid" is optional in the schema
// and dropping a high-severity finding from the inventory would be worse.
//
// On top of that, committed certificates and keys are modelled the way the
// CycloneDX 1.7 schema describes them (field names checked against
// bom-1.7.schema.json):
//
//   - a certificate is a component with cryptoProperties.assetType
//     "certificate" and certificateProperties (subjectName, issuerName,
//     notValidBefore, notValidAfter, certificateFormat, certificateFileExtension,
//     serialNumber, fingerprint, certificateExtensions);
//   - the signature algorithm and the subject public key are linked through
//     certificateProperties.relatedCryptographicAssets, because signatureAlgorithmRef,
//     subjectPublicKeyRef and certificateExtension are deprecated in 1.7;
//   - the subject public key, and every committed public or private key, is a
//     "related-crypto-material" component that never carries key bytes;
//   - algorithm components are shared (one per name and OID) and carry
//     nistQuantumSecurityLevel (0 for RSA, ECDSA, EdDSA, ECDH and DSA; the NIST
//     category for ML-DSA and ML-KEM);
//   - every asset has evidence.occurrences with the file path and line, and
//     "dependencies" link certificates to their algorithms and keys.
package cbom

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/radumarias/pqcscope-common/category"

	"github.com/radumarias/pqcscope-infra/internal/certscan"
	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
)

// Meta is the tool and target metadata in the BOM header.
type Meta struct {
	ToolName    string
	ToolVersion string
	Target      string
	Timestamp   time.Time // zero means now (UTC)
	Serial      string    // empty means a random RFC 4122 version 4 UUID URN
}

// Render encodes the scan as a CycloneDX 1.7 CBOM. config holds the nginx and
// sshd findings; certs is the certificate and key inventory with its findings.
func Render(meta Meta, config []result.Result, certs certscan.Report) ([]byte, error) {
	if meta.ToolName == "" {
		meta.ToolName = "pqcscope-infra"
	}
	if meta.Target == "" {
		meta.Target = "."
	}
	if meta.Timestamp.IsZero() {
		meta.Timestamp = time.Now().UTC()
	}
	if meta.Serial == "" {
		meta.Serial = newSerial()
	}
	b := &builder{components: []component{}, algs: map[string]*component{}, deps: map[string][]string{}}
	b.addConfig(config)
	b.addCertificates(certs)
	b.finish()

	doc := bom{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.7",
		SerialNumber: meta.Serial,
		Version:      1,
		Metadata: metadata{
			Timestamp: meta.Timestamp.UTC().Format(time.RFC3339),
			Tools: tools{Components: []component{{
				Type: "application", BOMRef: "pqcscope-infra", Name: meta.ToolName, Version: meta.ToolVersion,
			}}},
			Component:  component{Type: "application", BOMRef: "target", Name: meta.Target},
			Properties: b.notes,
		},
		Components:   b.components,
		Dependencies: b.dependencies,
	}
	return json.MarshalIndent(doc, "", "  ")
}

type builder struct {
	components   []component
	dependencies []dependency
	notes        []property
	algs         map[string]*component // shared algorithm components by bom-ref
	deps         map[string][]string
}

func (b *builder) note(name, format string, args ...any) {
	b.notes = append(b.notes, property{Name: name, Value: fmt.Sprintf(format, args...)})
}

// addConfig writes one algorithm component per nginx, sshd, Terraform or Kubernetes finding, as the
// main pqcscope CBOM writer does.
func (b *builder) addConfig(config []result.Result) {
	for i, f := range config {
		props := []property{
			{"pqcscope:rule", f.RuleID},
			{"pqcscope:verdict", string(f.Verdict)},
			{"pqcscope:category", string(f.Category)},
			{"pqcscope:severity", f.Severity},
		}
		if quantumVulnerable(f.Category) {
			props = append(props, property{"pqcscope:quantum", "vulnerable"})
		}
		props = append(props, property{"pqcscope:location", location(f.File, f.Line)})
		if f.API != "" {
			props = append(props, property{"pqcscope:api", f.API})
		}
		ap := &algorithmProperties{
			Primitive:            primitiveFor(f.Primitive),
			ExecutionEnvironment: "software-plain-ram",
		}
		// A removed hybrid is not a classical algorithm: only the
		// classical-only rules name a quantum-vulnerable algorithm.
		if f.RuleID == rules.NginxClassicalOnly || f.RuleID == rules.SSHClassicalOnly {
			ap.NistQuantumSecurityLevel = intp(0)
		}
		b.components = append(b.components, component{
			Type:        "cryptographic-asset",
			BOMRef:      fmt.Sprintf("crypto-%d-%s", i+1, f.RuleID),
			Name:        f.Algorithm,
			Description: f.Message,
			Evidence:    occurrence(f.File, f.Line),
			CryptoProperties: &cryptoProperties{
				AssetType:           "algorithm",
				OID:                 f.OID,
				AlgorithmProperties: ap,
			},
			Properties: props,
		})
	}
}

// addCertificates writes certificates, keys and the algorithms they share.
func (b *builder) addCertificates(r certscan.Report) {
	type key struct {
		path string
		line int
	}
	byItem := map[key][]result.Result{}
	for _, f := range r.Results {
		byItem[key{f.File, f.Line}] = append(byItem[key{f.File, f.Line}], f)
	}
	var certN, keyN int
	for _, it := range r.Items {
		fs := byItem[key{it.Path, it.Line}]
		switch it.Kind {
		case certscan.KindCertificate:
			certN++
			b.addCertificate(certN, it, fs)
		case certscan.KindPublicKey, certscan.KindPrivateKey:
			keyN++
			b.addKey(keyN, it, fs)
		default: // CRLs have no CycloneDX asset type
			b.note("pqcscope:not-in-cbom", "%s: %s from %s, no CycloneDX asset type", location(it.Path, it.Line), it.Kind, it.Issuer)
		}
	}
	for _, s := range r.Skipped {
		b.note("pqcscope:not-assessed", "%s: %s", location(s.Path, s.Line), s.Reason)
	}
}

func (b *builder) addCertificate(n int, it certscan.Item, fs []result.Result) {
	ref := fmt.Sprintf("crypto-cert-%d", n)
	var related []relatedAsset
	var depends []string

	// The subject public key is its own component, as the 1.7 schema models
	// it, and points at its algorithm.
	if pub := b.keyMaterial(ref+"-publickey", "public-key", "Subject public key ("+it.KeyLabel()+")", it, nil); pub != "" {
		related = append(related, relatedAsset{Type: "publicKey", Ref: pub})
		depends = append(depends, pub)
	}
	if sig := b.sigAlgorithm(it); sig != "" {
		related = append(related, relatedAsset{Type: "algorithm", Ref: sig})
		depends = append(depends, sig)
	}

	cp := &certificateProperties{
		SerialNumber:               it.Serial,
		SubjectName:                it.Subject,
		IssuerName:                 it.Issuer,
		NotValidBefore:             it.NotBefore.UTC().Format(time.RFC3339),
		NotValidAfter:              it.NotAfter.UTC().Format(time.RFC3339),
		CertificateFormat:          "X.509",
		CertificateFileExtension:   strings.TrimPrefix(path.Ext(strings.ToLower(it.Path)), "."),
		RelatedCryptographicAssets: related,
	}
	if it.Fingerprint != "" {
		cp.Fingerprint = &hash{Alg: "SHA-256", Content: it.Fingerprint}
	}
	if it.BasicConstraints != "" {
		cp.CertificateExtensions = []certExtension{{CommonExtensionName: "basicConstraints", CommonExtensionValue: it.BasicConstraints}}
	}
	props := append(findingProps(fs, it),
		property{"pqcscope:isCA", fmt.Sprint(it.IsCA)},
		property{"pqcscope:selfSigned", fmt.Sprint(it.SelfSigned)},
	)
	b.components = append(b.components, component{
		Type:        "cryptographic-asset",
		BOMRef:      ref,
		Name:        it.Subject,
		Description: topMessage(fs),
		Evidence:    occurrence(it.Path, it.Line),
		CryptoProperties: &cryptoProperties{
			AssetType:             "certificate",
			CertificateProperties: cp,
		},
		Properties: props,
	})
	b.deps[ref] = depends
}

// addKey writes a committed public or private key. Key bytes are never read
// into the report.
func (b *builder) addKey(n int, it certscan.Item, fs []result.Result) {
	ref := fmt.Sprintf("crypto-key-%d", n)
	typ, label := "public-key", "Public key"
	if it.Kind == certscan.KindPrivateKey {
		typ, label = "private-key", "Private key"
	}
	name := label + " (" + it.KeyLabel() + ")"
	if b.keyMaterial(ref, typ, name, it, fs) == "" {
		b.note("pqcscope:no-oid", "%s: %s %s: no algorithm OID, so no key algorithm component", location(it.Path, it.Line), it.Kind, it.KeyLabel())
	}
}

// keyMaterial adds a related-crypto-material component for the item's key and
// links it to the key algorithm when the OID is known. It returns the bom-ref.
func (b *builder) keyMaterial(ref, typ, name string, it certscan.Item, fs []result.Result) string {
	m := &relatedMaterial{Type: typ}
	if it.KeyBits > 0 {
		m.Size = intp(it.KeyBits)
	}
	if alg := b.keyAlgorithm(it); alg != "" {
		m.RelatedCryptographicAssets = []relatedAsset{{Type: "algorithm", Ref: alg}}
		b.deps[ref] = []string{alg}
	}
	var props []property
	if len(fs) > 0 {
		props = findingProps(fs, it)
	}
	b.components = append(b.components, component{
		Type:             "cryptographic-asset",
		BOMRef:           ref,
		Name:             name,
		Description:      topMessage(fs),
		Evidence:         occurrence(it.Path, it.Line),
		CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: m},
		Properties:       props,
	})
	return ref // listed even when the algorithm has no OID, just without a link
}

// keyAlgorithm returns the bom-ref of the shared component for the item's key
// algorithm, or "" when the algorithm has no OID.
func (b *builder) keyAlgorithm(it certscan.Item) string {
	if it.OID == "" {
		return ""
	}
	name := it.KeyLabel()
	ap := &algorithmProperties{ExecutionEnvironment: "software-plain-ram", Primitive: "unknown"}
	switch it.Family {
	case "ecdsa":
		ap.Primitive, ap.AlgorithmFamily, ap.NistQuantumSecurityLevel = "signature", "ECDSA", intp(0)
		if it.Curve != "" {
			ap.ParameterSetIdentifier = it.Curve
			ap.EllipticCurve = curveName(it.Curve)
		}
	case "rsa":
		ap.Primitive, ap.NistQuantumSecurityLevel = "pke", intp(0)
		if it.KeyBits > 0 {
			ap.ParameterSetIdentifier = fmt.Sprint(it.KeyBits)
		}
	case "eddsa":
		ap.Primitive, ap.AlgorithmFamily, ap.NistQuantumSecurityLevel = "signature", "EdDSA", intp(0)
	case "ecdh":
		ap.Primitive, ap.AlgorithmFamily, ap.NistQuantumSecurityLevel = "key-agree", "ECDH", intp(0)
	case "dsa":
		ap.Primitive, ap.AlgorithmFamily, ap.NistQuantumSecurityLevel = "signature", "DSA", intp(0)
	case "ml-dsa":
		ap.Primitive, ap.AlgorithmFamily, ap.ParameterSetIdentifier = "signature", "ML-DSA", it.Algorithm
		ap.NistQuantumSecurityLevel = pqcLevel(it.Algorithm)
	case "ml-kem":
		ap.Primitive, ap.AlgorithmFamily, ap.ParameterSetIdentifier = "kem", "ML-KEM", it.Algorithm
		ap.NistQuantumSecurityLevel = pqcLevel(it.Algorithm)
	}
	return b.algorithm(name, it.OID, ap, it.Path, it.Line)
}

// sigAlgorithm returns the bom-ref of the shared component for the
// certificate's signature algorithm, or "" when it cannot be read.
func (b *builder) sigAlgorithm(it certscan.Item) string {
	if it.SigAlgOID == "" {
		return ""
	}
	info, ok := sigAlgs[it.SigAlgOID]
	if !ok {
		info = sigAlg{name: it.SigAlgOID}
	}
	ap := &algorithmProperties{Primitive: "signature", AlgorithmFamily: info.family, ExecutionEnvironment: "software-plain-ram"}
	switch {
	case info.pqc != "":
		ap.NistQuantumSecurityLevel = pqcLevel(info.pqc)
	case info.family != "":
		ap.NistQuantumSecurityLevel = intp(0)
	}
	return b.algorithm(info.name, it.SigAlgOID, ap, it.Path, it.Line)
}

// algorithm returns the shared component for (name, oid), creating it on first
// use, and records where it was seen.
func (b *builder) algorithm(name, oid string, ap *algorithmProperties, file string, line int) string {
	ref := "crypto-alg-" + slug(name) + "-" + strings.ReplaceAll(oid, ".", "_")
	c, ok := b.algs[ref]
	if !ok {
		c = &component{
			Type:             "cryptographic-asset",
			BOMRef:           ref,
			Name:             name,
			CryptoProperties: &cryptoProperties{AssetType: "algorithm", OID: oid, AlgorithmProperties: ap},
			Evidence:         &evidence{},
		}
		b.algs[ref] = c
	}
	occ := occurrenceItem(file, line)
	for _, o := range c.Evidence.Occurrences {
		if o == occ {
			return ref
		}
	}
	c.Evidence.Occurrences = append(c.Evidence.Occurrences, occ)
	return ref
}

// finish appends the shared algorithm components and the dependency graph in a
// stable order.
func (b *builder) finish() {
	refs := make([]string, 0, len(b.algs))
	for r := range b.algs {
		refs = append(refs, r)
	}
	sort.Strings(refs)
	for _, r := range refs {
		b.components = append(b.components, *b.algs[r])
	}
	owners := make([]string, 0, len(b.deps))
	for r, d := range b.deps {
		if len(d) > 0 {
			owners = append(owners, r)
		}
	}
	sort.Strings(owners)
	for _, r := range owners {
		d := b.deps[r]
		sort.Strings(d)
		b.dependencies = append(b.dependencies, dependency{Ref: r, DependsOn: d})
	}
}

// findingProps are the pqcscope:* properties for the findings on one asset.
func findingProps(fs []result.Result, it certscan.Item) []property {
	props := []property{}
	if len(fs) == 0 {
		return append(props, property{"pqcscope:location", location(it.Path, it.Line)})
	}
	top := fs[0]
	quantum := false
	for _, f := range fs {
		props = append(props, property{"pqcscope:rule", f.RuleID})
		if result.SeverityRank(f.Severity) > result.SeverityRank(top.Severity) {
			top = f
		}
		quantum = quantum || quantumVulnerable(f.Category)
	}
	props = append(props,
		property{"pqcscope:verdict", string(top.Verdict)},
		property{"pqcscope:category", string(top.Category)},
		property{"pqcscope:severity", top.Severity},
	)
	if quantum {
		props = append(props, property{"pqcscope:quantum", "vulnerable"})
	}
	return append(props, property{"pqcscope:location", location(it.Path, it.Line)})
}

// topMessage is the message of the most severe finding.
func topMessage(fs []result.Result) string {
	var top *result.Result
	for i := range fs {
		if top == nil || result.SeverityRank(fs[i].Severity) > result.SeverityRank(top.Severity) {
			top = &fs[i]
		}
	}
	if top == nil {
		return ""
	}
	return top.Message
}

func quantumVulnerable(c category.Category) bool {
	return c == category.QuantumVulnerable || c == category.HybridDisabled
}

func location(file string, line int) string {
	if line > 0 {
		return fmt.Sprintf("%s:%d", file, line)
	}
	return file
}

func occurrence(file string, line int) *evidence {
	return &evidence{Occurrences: []occurrenceT{occurrenceItem(file, line)}}
}

func occurrenceItem(file string, line int) occurrenceT {
	return occurrenceT{Location: file, Line: line}
}

func intp(n int) *int { return &n }

func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

// primitiveFor maps a finding's primitive to the CycloneDX enum.
func primitiveFor(p string) string {
	switch p {
	case "key-exchange", "keyexchange":
		return "key-agree"
	case "key-agree", "kem", "signature", "hash", "pke", "mac", "block-cipher", "stream-cipher", "kdf", "ae", "xof":
		return p
	case "":
		return "other"
	}
	return "other"
}

// curveName maps a curve label to the CycloneDX ellipticCurve enum.
func curveName(c string) string {
	switch c {
	case "P-224":
		return "secg/secp224r1"
	case "P-256":
		return "secg/secp256r1"
	case "P-384":
		return "secg/secp384r1"
	case "P-521":
		return "secg/secp521r1"
	}
	return ""
}

// pqcLevel is the NIST post-quantum security category of an ML-DSA or ML-KEM
// parameter set (FIPS 203 and 204), or nil if the name is not one.
func pqcLevel(name string) *int {
	switch name {
	case "ML-KEM-512":
		return intp(1)
	case "ML-DSA-44":
		return intp(2)
	case "ML-KEM-768", "ML-DSA-65":
		return intp(3)
	case "ML-KEM-1024", "ML-DSA-87":
		return intp(5)
	}
	return nil
}

type sigAlg struct {
	name   string
	family string // CycloneDX algorithmFamily, "" if unknown
	pqc    string // parameter set name for ML-DSA, "" otherwise
}

// sigAlgs names the signature algorithm OIDs that appear in X.509
// certificates.
var sigAlgs = map[string]sigAlg{
	"1.2.840.113549.1.1.4":    {name: "md5WithRSAEncryption", family: "RSASSA-PKCS1"},
	"1.2.840.113549.1.1.5":    {name: "sha1WithRSAEncryption", family: "RSASSA-PKCS1"},
	"1.2.840.113549.1.1.10":   {name: "id-RSASSA-PSS", family: "RSASSA-PSS"},
	"1.2.840.113549.1.1.11":   {name: "sha256WithRSAEncryption", family: "RSASSA-PKCS1"},
	"1.2.840.113549.1.1.12":   {name: "sha384WithRSAEncryption", family: "RSASSA-PKCS1"},
	"1.2.840.113549.1.1.13":   {name: "sha512WithRSAEncryption", family: "RSASSA-PKCS1"},
	"1.2.840.10040.4.3":       {name: "dsa-with-sha1", family: "DSA"},
	"2.16.840.1.101.3.4.3.2":  {name: "id-dsa-with-sha256", family: "DSA"},
	"1.2.840.10045.4.1":       {name: "ecdsa-with-SHA1", family: "ECDSA"},
	"1.2.840.10045.4.3.2":     {name: "ecdsa-with-SHA256", family: "ECDSA"},
	"1.2.840.10045.4.3.3":     {name: "ecdsa-with-SHA384", family: "ECDSA"},
	"1.2.840.10045.4.3.4":     {name: "ecdsa-with-SHA512", family: "ECDSA"},
	"1.3.101.112":             {name: "Ed25519", family: "EdDSA"},
	"1.3.101.113":             {name: "Ed448", family: "EdDSA"},
	"2.16.840.1.101.3.4.3.17": {name: "ML-DSA-44", family: "ML-DSA", pqc: "ML-DSA-44"},
	"2.16.840.1.101.3.4.3.18": {name: "ML-DSA-65", family: "ML-DSA", pqc: "ML-DSA-65"},
	"2.16.840.1.101.3.4.3.19": {name: "ML-DSA-87", family: "ML-DSA", pqc: "ML-DSA-87"},
}

// newSerial returns a random RFC 4122 version 4 UUID URN, the form the
// CycloneDX schema requires for serialNumber.
func newSerial() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	SerialNumber string       `json:"serialNumber"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies,omitempty"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      tools      `json:"tools"`
	Component  component  `json:"component"`
	Properties []property `json:"properties,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	Evidence         *evidence         `json:"evidence,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type evidence struct {
	Occurrences []occurrenceT `json:"occurrences"`
}

type occurrenceT struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type cryptoProperties struct {
	AssetType                       string                 `json:"assetType"`
	OID                             string                 `json:"oid,omitempty"`
	AlgorithmProperties             *algorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties           *certificateProperties `json:"certificateProperties,omitempty"`
	RelatedCryptoMaterialProperties *relatedMaterial       `json:"relatedCryptoMaterialProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive                string `json:"primitive"`
	AlgorithmFamily          string `json:"algorithmFamily,omitempty"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	EllipticCurve            string `json:"ellipticCurve,omitempty"`
	ExecutionEnvironment     string `json:"executionEnvironment,omitempty"`
	NistQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type certificateProperties struct {
	SerialNumber               string          `json:"serialNumber,omitempty"`
	SubjectName                string          `json:"subjectName"`
	IssuerName                 string          `json:"issuerName"`
	NotValidBefore             string          `json:"notValidBefore"`
	NotValidAfter              string          `json:"notValidAfter"`
	CertificateFormat          string          `json:"certificateFormat"`
	CertificateFileExtension   string          `json:"certificateFileExtension,omitempty"`
	Fingerprint                *hash           `json:"fingerprint,omitempty"`
	CertificateExtensions      []certExtension `json:"certificateExtensions,omitempty"`
	RelatedCryptographicAssets []relatedAsset  `json:"relatedCryptographicAssets,omitempty"`
}

type certExtension struct {
	CommonExtensionName  string `json:"commonExtensionName"`
	CommonExtensionValue string `json:"commonExtensionValue"`
}

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type relatedMaterial struct {
	Type                       string         `json:"type"`
	Size                       *int           `json:"size,omitempty"`
	RelatedCryptographicAssets []relatedAsset `json:"relatedCryptographicAssets,omitempty"`
}

type relatedAsset struct {
	Type string `json:"type"`
	Ref  string `json:"ref"`
}
