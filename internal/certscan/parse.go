// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/radumarias/pqcscope-common/oid"
)

// algInfo is what we learn about a key's algorithm.
type algInfo struct {
	Name   string
	Family string
	Bits   int
	Curve  string
	OID    string
}

var (
	oidRSA       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublic  = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidDSA       = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
	oidEd25519   = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidEd448     = asn1.ObjectIdentifier{1, 3, 101, 113}
	oidX25519    = asn1.ObjectIdentifier{1, 3, 101, 110}
	oidX448      = asn1.ObjectIdentifier{1, 3, 101, 111}
	oidCurveP224 = asn1.ObjectIdentifier{1, 3, 132, 0, 33}
	oidCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidCurveP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}
	oidCurveP521 = asn1.ObjectIdentifier{1, 3, 132, 0, 35}
	pqcByOID     = map[string]algInfo{}
	curveByOID   = map[string]algInfo{}
	simpleByOID  = map[string]algInfo{}
	pqcNames     = []struct{ name, family, dotted string }{
		{"ML-DSA-44", familyMLDSA, oid.MLDSA44},
		{"ML-DSA-65", familyMLDSA, oid.MLDSA65},
		{"ML-DSA-87", familyMLDSA, oid.MLDSA87},
		{"ML-KEM-512", familyMLKEM, oid.MLKEM512},
		{"ML-KEM-768", familyMLKEM, oid.MLKEM768},
		{"ML-KEM-1024", familyMLKEM, oid.MLKEM1024},
	}
)

func init() {
	for _, p := range pqcNames {
		pqcByOID[p.dotted] = algInfo{Name: p.name, Family: p.family, OID: p.dotted}
	}
	for _, c := range []struct {
		o    asn1.ObjectIdentifier
		name string
		bits int
	}{
		{oidCurveP224, "P-224", 224},
		{oidCurveP256, "P-256", 256},
		{oidCurveP384, "P-384", 384},
		{oidCurveP521, "P-521", 521},
	} {
		curveByOID[c.o.String()] = algInfo{Name: c.name, Family: familyECDSA, Bits: c.bits, Curve: c.name, OID: c.o.String()}
	}
	simpleByOID[oidEd25519.String()] = algInfo{Name: "Ed25519", Family: familyEdDSA, Bits: 256, OID: oid.Ed25519}
	simpleByOID[oidEd448.String()] = algInfo{Name: "Ed448", Family: familyEdDSA, Bits: 448, OID: oid.Ed448}
	simpleByOID[oidX25519.String()] = algInfo{Name: "X25519", Family: familyECDH, Bits: 256, OID: oid.X25519}
	simpleByOID[oidX448.String()] = algInfo{Name: "X448", Family: familyECDH, Bits: 448, OID: oid.X448}
}

// algByOID resolves an algorithm identifier. It does not need the key to be
// parseable by crypto/x509, so ML-DSA and other algorithms the standard
// library does not know still resolve by OID.
func algByOID(id asn1.ObjectIdentifier, params asn1.RawValue) algInfo {
	s := id.String()
	if a, ok := pqcByOID[s]; ok {
		return a
	}
	if a, ok := simpleByOID[s]; ok {
		return a
	}
	switch {
	case id.Equal(oidRSA):
		return algInfo{Name: "RSA", Family: familyRSA, OID: oid.RSA}
	case id.Equal(oidDSA):
		return algInfo{Name: "DSA", Family: familyDSA}
	case id.Equal(oidECPublic):
		var curve asn1.ObjectIdentifier
		if len(params.FullBytes) > 0 {
			if _, err := asn1.Unmarshal(params.FullBytes, &curve); err == nil {
				if a, ok := curveByOID[curve.String()]; ok {
					return a
				}
				return algInfo{Name: "ECDSA", Family: familyECDSA, Curve: curve.String(), OID: oid.ECPublicKey}
			}
		}
		return algInfo{Name: "ECDSA", Family: familyECDSA, OID: oid.ECPublicKey}
	}
	return algInfo{Name: id.String(), Family: familyOther, OID: s}
}

// algFromKey refines an algorithm using a key parsed by crypto/x509.
func algFromKey(base algInfo, pub any) algInfo {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		base.Bits = k.N.BitLen()
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		base.Name = name
		base.Curve = name
		base.Bits = k.Curve.Params().BitSize
		if d, ok := oid.Lookup(name); ok {
			base.OID = d
		}
	case ed25519.PublicKey:
		// resolved by OID already
	case *ecdh.PublicKey:
		// resolved by OID already
	}
	return base
}

type spkiAlg struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// algFromSPKI reads the algorithm identifier out of a SubjectPublicKeyInfo.
func algFromSPKI(der []byte) (algInfo, error) {
	var s spkiAlg
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil {
		return algInfo{}, err
	}
	if len(rest) != 0 {
		return algInfo{}, errors.New("trailing data after public key")
	}
	a := algByOID(s.Algorithm.Algorithm, s.Algorithm.Parameters)
	if a.Family == familyRSA {
		// RSAPublicKey ::= SEQUENCE { modulus INTEGER, exponent INTEGER }
		var pk struct {
			N *big.Int
			E int
		}
		if _, err := asn1.Unmarshal(s.PublicKey.Bytes, &pk); err == nil && pk.N != nil {
			a.Bits = pk.N.BitLen()
		}
	}
	return a, nil
}

func certAlgorithm(c *x509.Certificate) algInfo {
	a, err := algFromSPKI(c.RawSubjectPublicKeyInfo)
	if err != nil {
		return algInfo{Name: "unknown", Family: familyUnknown}
	}
	return algFromKey(a, c.PublicKey)
}

func nameString(n pkix.Name) string {
	s := n.String()
	if s == "" {
		return "(empty)"
	}
	return s
}

func certItem(c *x509.Certificate, path string, line int, format string) Item {
	a := certAlgorithm(c)
	selfSigned := false
	if bytes.Equal(c.RawSubject, c.RawIssuer) {
		err := c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
		selfSigned = err == nil || errors.Is(err, x509.ErrUnsupportedAlgorithm)
	}
	// A v1 self-signed certificate has no extensions at all. That is how the
	// oldest roots look, so treat it as a CA. A v3 self-signed certificate with
	// no BasicConstraints is treated as a leaf.
	isCA := c.BasicConstraintsValid && c.IsCA
	if !c.BasicConstraintsValid && c.Version == 1 && selfSigned {
		isCA = true
	}
	bc := ""
	if c.BasicConstraintsValid {
		bc = "CA:FALSE"
		if c.IsCA {
			bc = "CA:TRUE"
		}
	}
	sum := sha256.Sum256(c.Raw)
	return Item{
		Kind: KindCertificate, Path: path, Line: line, Format: format,
		Algorithm: a.Name, Family: a.Family, KeyBits: a.Bits, Curve: a.Curve, OID: a.OID,
		Subject: nameString(c.Subject), Issuer: nameString(c.Issuer),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		IsCA: isCA, SelfSigned: selfSigned,
		SigAlg:    c.SignatureAlgorithm.String(),
		SigAlgOID: certSigAlgOID(c.Raw),
		Serial:    c.SerialNumber.Text(16), Fingerprint: hex.EncodeToString(sum[:]),
		BasicConstraints: bc,
	}
}

// certSigAlgOID reads the outer signatureAlgorithm of a DER certificate. It
// does not depend on crypto/x509 knowing the algorithm, so ML-DSA certificates
// resolve too.
func certSigAlgOID(der []byte) string {
	var c struct {
		TBS  asn1.RawValue
		Algo pkix.AlgorithmIdentifier
		Sig  asn1.BitString
	}
	if rest, err := asn1.Unmarshal(der, &c); err != nil || len(rest) != 0 {
		return ""
	}
	return c.Algo.Algorithm.String()
}

func crlItem(l *x509.RevocationList, path string, line int, format string) Item {
	return Item{
		Kind: KindCRL, Path: path, Line: line, Format: format,
		Algorithm: "n/a", Family: familyOther,
		Issuer: nameString(l.Issuer),
		SigAlg: l.SignatureAlgorithm.String(),
	}
}

func pubItem(a algInfo, path string, line int, format string) Item {
	return Item{
		Kind: KindPublicKey, Path: path, Line: line, Format: format,
		Algorithm: a.Name, Family: a.Family, KeyBits: a.Bits, Curve: a.Curve, OID: a.OID,
	}
}

func privItem(a algInfo, encrypted bool, path string, line int, format string) Item {
	return Item{
		Kind: KindPrivateKey, Path: path, Line: line, Format: format,
		Algorithm: a.Name, Family: a.Family, KeyBits: a.Bits, Curve: a.Curve, OID: a.OID,
		Encrypted: encrypted,
	}
}

var unknownAlg = algInfo{Name: "unknown", Family: familyUnknown}

// parsePrivateDER identifies an unencrypted private key in DER form. The
// returned algInfo carries no key bytes. kind is the PEM label or "" for a
// bare DER file, in which case every layout is tried.
func parsePrivateDER(der []byte, label string) (algInfo, bool) {
	try := func(l string) bool { return label == "" || label == l }
	if try("PRIVATE KEY") {
		if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
			switch k := k.(type) {
			case *rsa.PrivateKey:
				return algInfo{Name: "RSA", Family: familyRSA, Bits: k.N.BitLen(), OID: oid.RSA}, true
			case *ecdsa.PrivateKey:
				return algFromKey(algInfo{Name: "ECDSA", Family: familyECDSA, OID: oid.ECPublicKey}, &k.PublicKey), true
			case ed25519.PrivateKey:
				return simpleByOID[oidEd25519.String()], true
			case *ecdh.PrivateKey:
				return simpleByOID[oidX25519.String()], true
			}
		}
		// ML-DSA, ML-KEM and anything else crypto/x509 cannot parse: read the
		// algorithm identifier only.
		var p struct {
			Version int
			Algo    pkix.AlgorithmIdentifier
			Key     []byte
		}
		if rest, err := asn1.Unmarshal(der, &p); err == nil && len(rest) == 0 {
			defer clear(p.Key)
			return algByOID(p.Algo.Algorithm, p.Algo.Parameters), true
		}
	}
	if try("RSA PRIVATE KEY") {
		if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
			return algInfo{Name: "RSA", Family: familyRSA, Bits: k.N.BitLen(), OID: oid.RSA}, true
		}
	}
	if try("EC PRIVATE KEY") {
		if k, err := x509.ParseECPrivateKey(der); err == nil {
			return algFromKey(algInfo{Name: "ECDSA", Family: familyECDSA, OID: oid.ECPublicKey}, &k.PublicKey), true
		}
	}
	return unknownAlg, false
}

func parsePublicDER(der []byte, label string) (algInfo, error) {
	if label == "RSA PUBLIC KEY" {
		k, err := x509.ParsePKCS1PublicKey(der)
		if err != nil {
			return algInfo{}, err
		}
		return algInfo{Name: "RSA", Family: familyRSA, Bits: k.N.BitLen(), OID: oid.RSA}, nil
	}
	a, err := algFromSPKI(der)
	if err != nil {
		return algInfo{}, err
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		a = algFromKey(a, pub)
	}
	return a, nil
}

// handleBlock converts one PEM block into zero or one items. Private key
// bytes are cleared before it returns.
func handleBlock(b *pem.Block, path string, line int) (*Item, *Skip) {
	defer clear(b.Bytes)
	skip := func(format string, args ...any) (*Item, *Skip) {
		return nil, &Skip{Path: path, Line: line, Reason: fmt.Sprintf(format, args...)}
	}
	typ := b.Type
	switch {
	case typ == "CERTIFICATE" || typ == "X509 CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return skip("unparseable %s block: %v", typ, shortErr(err))
		}
		it := certItem(c, path, line, "pem")
		return &it, nil
	case typ == "TRUSTED CERTIFICATE":
		var raw asn1.RawValue
		if _, err := asn1.Unmarshal(b.Bytes, &raw); err != nil {
			return skip("unparseable TRUSTED CERTIFICATE block: %v", shortErr(err))
		}
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			return skip("unparseable TRUSTED CERTIFICATE block: %v", shortErr(err))
		}
		it := certItem(c, path, line, "pem")
		return &it, nil
	case typ == "X509 CRL":
		l, err := x509.ParseRevocationList(b.Bytes)
		if err != nil {
			return skip("unparseable X509 CRL block: %v", shortErr(err))
		}
		it := crlItem(l, path, line, "pem")
		return &it, nil
	case typ == "PUBLIC KEY" || typ == "RSA PUBLIC KEY":
		a, err := parsePublicDER(b.Bytes, typ)
		if err != nil {
			return skip("unparseable %s block: %v", typ, shortErr(err))
		}
		it := pubItem(a, path, line, "pem")
		return &it, nil
	case typ == "OPENSSH PRIVATE KEY":
		a, enc, ok := parseOpenSSHPrivate(b.Bytes)
		if !ok {
			a, enc = unknownAlg, true
		}
		it := privItem(a, enc, path, line, "pem")
		return &it, nil
	case strings.HasSuffix(typ, "PRIVATE KEY") || strings.HasSuffix(typ, "PRIVATE KEY BLOCK"):
		return privateBlock(b, path, line)
	}
	// Other block types (CSRs, DH parameters, ...) are not inventoried.
	return nil, nil
}

func privateBlock(b *pem.Block, path string, line int) (*Item, *Skip) {
	enc := b.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED")
	if enc {
		// The key is not readable; the label still tells us the family.
		a := unknownAlg
		switch b.Type {
		case "RSA PRIVATE KEY":
			a = algInfo{Name: "RSA", Family: familyRSA, OID: oid.RSA}
		case "EC PRIVATE KEY":
			a = algInfo{Name: "ECDSA", Family: familyECDSA, OID: oid.ECPublicKey}
		}
		it := privItem(a, true, path, line, "pem")
		return &it, nil
	}
	a, ok := parsePrivateDER(b.Bytes, b.Type)
	if !ok {
		a = unknownAlg
		switch b.Type {
		case "RSA PRIVATE KEY":
			a = algInfo{Name: "RSA", Family: familyRSA, OID: oid.RSA}
		case "EC PRIVATE KEY":
			a = algInfo{Name: "ECDSA", Family: familyECDSA, OID: oid.ECPublicKey}
		}
	}
	it := privItem(a, false, path, line, "pem")
	return &it, nil
}

// shortErr keeps parse errors to one line and never echoes input bytes.
func shortErr(err error) string {
	s := err.Error()
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
