// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// gen writes the certificate and key fixtures in this directory.
//
//	go run testdata/certs/gen.go testdata/certs
//
// Every key here is a throwaway generated for tests. None protects anything.
// The output is committed because key generation is random; the golden files
// under testdata/golden depend on it. Dates are fixed so the golden files do
// not depend on the clock.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var out = "testdata/certs"

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func write(name string, data []byte) {
	p := filepath.Join(out, name)
	check(os.MkdirAll(filepath.Dir(p), 0o755))
	check(os.WriteFile(p, data, 0o644))
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func date(y, m, d int) time.Time { return time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC) }

var serial int64 = 1000

func tmpl(cn string, ca bool, notAfter time.Time) *x509.Certificate {
	serial++
	t := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"pqcscope test fixture"}},
		NotBefore:    date(2026, 1, 1),
		NotAfter:     notAfter,
	}
	if ca {
		t.IsCA = true
		t.BasicConstraintsValid = true
		t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		t.BasicConstraintsValid = true
		t.KeyUsage = x509.KeyUsageDigitalSignature
		t.DNSNames = []string{"test.invalid"}
	}
	return t
}

func ecKey(c elliptic.Curve) *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(c, rand.Reader)) }

func issue(t, parent *x509.Certificate, pub, signer any) (*x509.Certificate, []byte) {
	if parent == nil {
		parent = t
	}
	der := must(x509.CreateCertificate(rand.Reader, t, parent, pub, signer))
	return must(x509.ParseCertificate(der)), der
}

func pkcs8(k any) []byte { return must(x509.MarshalPKCS8PrivateKey(k)) }
func pkix_(k any) []byte { return must(x509.MarshalPKIXPublicKey(k)) }

// ---- hand-built certificate, for ML-DSA and v1 cases crypto/x509 cannot create ----

type tbs struct {
	Version    int `asn1:"optional,explicit,default:0,tag:0"`
	Serial     *big.Int
	SigAlg     pkix.AlgorithmIdentifier
	Issuer     asn1.RawValue
	Validity   struct{ NotBefore, NotAfter time.Time }
	Subject    asn1.RawValue
	SPKI       asn1.RawValue
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

var oidECDSASHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}

func nameDER(cn string) asn1.RawValue {
	rdn := must(asn1.Marshal(pkix.Name{CommonName: cn}.ToRDNSequence()))
	return asn1.RawValue{FullBytes: rdn}
}

// handBuilt makes a certificate with the given SubjectPublicKeyInfo. The
// signature is a real ECDSA-SHA256 signature by signer, so the certificate
// parses and a self-signed one verifies when the SPKI is signer's own key.
func handBuilt(version int, cn, issuerCN string, spki []byte, notAfter time.Time, ext []pkix.Extension, signer *ecdsa.PrivateKey) []byte {
	t := tbs{
		Version: version, Serial: big.NewInt(9000 + int64(version)),
		SigAlg: pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256},
		Issuer: nameDER(issuerCN), Subject: nameDER(cn),
		SPKI:       asn1.RawValue{FullBytes: spki},
		Extensions: ext,
	}
	t.Validity.NotBefore, t.Validity.NotAfter = date(2026, 1, 1), notAfter
	tbsDER := must(asn1.Marshal(t))
	h := sha256.Sum256(tbsDER)
	sig := must(ecdsa.SignASN1(rand.Reader, signer, h[:]))
	return must(asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbsDER}, pkix.AlgorithmIdentifier{Algorithm: oidECDSASHA256}, asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}}))
}

var (
	oidMLDSA65  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	oidMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
)

// syntheticSPKI builds a SubjectPublicKeyInfo with the given algorithm OID and
// random bytes of the right length. It is not a real key.
func syntheticSPKI(alg asn1.ObjectIdentifier, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return must(asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: alg}, asn1.BitString{Bytes: b, BitLength: n * 8}}))
}

// ---- OpenSSH wire format ----

func sshString(b []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
	return append(out, b...)
}

func sshMpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshString(b)
}

func sshEd25519Blob(pub ed25519.PublicKey) []byte {
	return append(sshString([]byte("ssh-ed25519")), sshString(pub)...)
}

func main() {
	if len(os.Args) > 1 {
		out = os.Args[1]
	}

	// Chain: P-256 root -> P-256 intermediate -> P-256 leaf.
	rootKey := ecKey(elliptic.P256())
	rootT := tmpl("pqcscope test P-256 Root CA", true, date(2036, 12, 31))
	rootC, rootDER := issue(rootT, nil, &rootKey.PublicKey, rootKey)
	write("p256-root-ca.pem", pemOf("CERTIFICATE", rootDER))

	intKey := ecKey(elliptic.P256())
	intT := tmpl("pqcscope test P-256 Intermediate CA", true, date(2029, 6, 30))
	intC, intDER := issue(intT, rootC, &intKey.PublicKey, rootKey)
	write("p256-intermediate-ca.crt", pemOf("CERTIFICATE", intDER))

	leafKey := ecKey(elliptic.P256())
	_, leafDER := issue(tmpl("p256-leaf.test.invalid", false, date(2027, 6, 30)), intC, &leafKey.PublicKey, intKey)
	write("p256-leaf.pem", pemOf("CERTIFICATE", leafDER))
	write("p256-public.pub", pemOf("PUBLIC KEY", pkix_(&leafKey.PublicKey)))
	write("p256-private.key", pemOf("PRIVATE KEY", pkcs8(leafKey)))

	// P-384 leaf as DER, valid past 2030.
	p384 := ecKey(elliptic.P384())
	_, p384DER := issue(tmpl("p384-leaf.test.invalid", false, date(2032, 1, 1)), intC, &p384.PublicKey, intKey)
	write("p384-leaf.cer", p384DER)
	write("p384-sec1-private.key", pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(p384))))

	// RSA.
	rsa2048 := must(rsa.GenerateKey(rand.Reader, 2048))
	_, rsaDER := issue(tmpl("rsa2048-leaf.test.invalid", false, date(2031, 3, 1)), intC, &rsa2048.PublicKey, intKey)
	write("rsa2048-leaf.pem", pemOf("CERTIFICATE", rsaDER))
	write("rsa2048-public.pub", pemOf("PUBLIC KEY", pkix_(&rsa2048.PublicKey)))
	write("rsa2048-pkcs1-private.key", pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsa2048)))
	write("rsa2048-private.der", pkcs8(rsa2048))

	rsa3072 := must(rsa.GenerateKey(rand.Reader, 3072))
	_, rsaCADER := issue(tmpl("pqcscope test RSA-3072 Root CA", true, date(2037, 1, 1)), nil, &rsa3072.PublicKey, rsa3072)
	write("rsa3072-root-ca.pem", pemOf("CERTIFICATE", rsaCADER))

	rsa1024 := must(rsa.GenerateKey(rand.Reader, 1024))
	_, rsaWeakDER := issue(tmpl("rsa1024-weak.test.invalid", false, date(2027, 1, 1)), intC, &rsa1024.PublicKey, intKey)
	write("rsa1024-weak.pem", pemOf("CERTIFICATE", rsaWeakDER))

	// Ed25519, valid past 2035.
	edPub, edPriv := must2(ed25519.GenerateKey(rand.Reader))
	_, edDER := issue(tmpl("ed25519-leaf.test.invalid", false, date(2040, 1, 1)), intC, edPub, intKey)
	write("ed25519-leaf.pem", pemOf("CERTIFICATE", edDER))
	write("ed25519-private.key", pemOf("PRIVATE KEY", pkcs8(edPriv)))

	// A self-signed leaf (v3, CA=false): a leaf, not a CA.
	ssKey := ecKey(elliptic.P256())
	st := tmpl("selfsigned-leaf.test.invalid", false, date(2028, 1, 1))
	_, ssDER := issue(st, nil, &ssKey.PublicKey, ssKey)
	write("p256-selfsigned-leaf.pem", pemOf("CERTIFICATE", ssDER))

	// A v1 self-signed P-256 root: the oldest roots have no extensions.
	v1Key := ecKey(elliptic.P256())
	v1DER := handBuilt(0, "pqcscope test P-256 v1 Root", "pqcscope test P-256 v1 Root", pkix_(&v1Key.PublicKey), date(2030, 1, 1), nil, v1Key)
	write("p256-v1-root.der", v1DER)

	// ML-DSA-65 certificate and public key. Synthetic: the key bytes are random
	// and the signature is ECDSA; only the algorithm OID matters to the scanner.
	sigKey := ecKey(elliptic.P256())
	mldsaSPKI := syntheticSPKI(oidMLDSA65, 1952)
	write("mldsa65-leaf.pem", pemOf("CERTIFICATE", handBuilt(2, "mldsa65-leaf.test.invalid", "pqcscope test synthetic issuer", mldsaSPKI, date(2040, 1, 1), nil, sigKey)))
	write("mldsa65-public.pub", pemOf("PUBLIC KEY", mldsaSPKI))
	write("mlkem768-public.pub", pemOf("PUBLIC KEY", syntheticSPKI(oidMLKEM768, 1184)))

	// CRLs.
	crl := must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: date(2026, 6, 1), NextUpdate: date(2026, 7, 1),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(42), RevocationTime: date(2026, 5, 1)}},
	}, intC, intKey))
	write("p256-intermediate.crl", pemOf("X509 CRL", crl))
	crl2 := must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: date(2026, 6, 1), NextUpdate: date(2026, 7, 1),
	}, rootC, rootKey))
	write("p256-root.crl.der", crl2)

	// Encrypted and OpenSSH private keys. The encrypted one is random bytes
	// under the right label: crypto/x509 cannot write PBES2, and the scanner
	// never decrypts.
	fake := make([]byte, 96)
	_, _ = rand.Read(fake)
	write("encrypted-pkcs8.key", pemOf("ENCRYPTED PRIVATE KEY", fake))
	write("ssh/id_ed25519.pub", append([]byte("ssh-ed25519 "+b64(sshEd25519Blob(edPub))+" fixture@test.invalid"), '\n'))
	write("ssh/id_rsa.pub", append([]byte("ssh-rsa "+b64(append(append(sshString([]byte("ssh-rsa")), sshMpint(big.NewInt(int64(rsa2048.E)))...), sshMpint(rsa2048.N)...))+" fixture@test.invalid"), '\n'))
	write("ssh/id_ed25519", pemOf("OPENSSH PRIVATE KEY", opensshPrivate(edPub, edPriv)))

	// PEM inside a text file, indented as it would be in a Helm values file.
	write("embedded/values.yaml", []byte("# Helm values with certificate material pasted in.\ntls:\n  cert: |\n"+indent(string(pemOf("CERTIFICATE", leafDER)), "    ")+"  key: |\n"+indent(string(pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(ssKey)))), "    ")))

	// Things that must not produce items.
	write("embedded/no-pem.txt", []byte("This file mentions certificates but contains none.\n"))
	write("embedded/truncated.pem", append(pemOf("CERTIFICATE", leafDER)[:120], '\n'))
	fakeP12 := make([]byte, 64)
	_, _ = rand.Read(fakeP12)
	write("keystores/fixture.p12", fakeP12)
	fmt.Println("wrote fixtures to", out)
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}

func b64(b []byte) string { return base64Std(b) }

func indent(s, p string) string {
	var out string
	for _, l := range splitLines(s) {
		out += p + l + "\n"
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '\n' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// opensshPrivate builds an unencrypted openssh-key-v1 Ed25519 key.
func opensshPrivate(pub ed25519.PublicKey, priv ed25519.PrivateKey) []byte {
	pubBlob := sshEd25519Blob(pub)
	var priv1 []byte
	priv1 = binary.BigEndian.AppendUint32(priv1, 0x01020304)
	priv1 = binary.BigEndian.AppendUint32(priv1, 0x01020304)
	priv1 = append(priv1, sshString([]byte("ssh-ed25519"))...)
	priv1 = append(priv1, sshString(pub)...)
	priv1 = append(priv1, sshString(priv)...)
	priv1 = append(priv1, sshString([]byte("fixture"))...)
	for i := byte(1); len(priv1)%8 != 0; i++ {
		priv1 = append(priv1, i)
	}
	b := []byte("openssh-key-v1\x00")
	b = append(b, sshString([]byte("none"))...)
	b = append(b, sshString([]byte("none"))...)
	b = append(b, sshString(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshString(pubBlob)...)
	b = append(b, sshString(priv1)...)
	return b
}

func base64Std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
