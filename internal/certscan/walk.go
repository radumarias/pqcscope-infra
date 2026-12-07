// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Size limits. Files with a certificate or key extension are read up to
// maxCryptoFile; any other text file is searched for PEM blocks up to
// maxTextFile.
const (
	maxCryptoFile = 4 << 20
	maxTextFile   = 1 << 20
)

var (
	// cryptoExts are parsed as PEM or DER whatever their content.
	cryptoExts = map[string]bool{".pem": true, ".crt": true, ".cer": true, ".der": true, ".key": true, ".pub": true, ".crl": true}
	// keystoreExts hold keys in containers this version does not open.
	keystoreExts = map[string]bool{".p12": true, ".pfx": true, ".jks": true, ".jceks": true, ".keystore": true, ".bks": true}
	pemBegin     = []byte("-----BEGIN ")
)

// Scan walks root and inventories the certificate and key material under it.
// It does not follow symlinks and skips .git directories. root may be a file.
func Scan(root string) (Report, error) {
	var rep Report
	info, err := os.Stat(root)
	if err != nil {
		return rep, err
	}
	if !info.IsDir() {
		rep.scanFile(root, filepath.Base(root), info.Size())
		rep.finish()
		return rep, nil
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			rel, _ := filepath.Rel(root, p)
			rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(rel), Reason: "unreadable: " + shortErr(err)})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks, devices, sockets
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		rep.scanFile(p, filepath.ToSlash(rel), fi.Size())
		return nil
	})
	if err != nil {
		return rep, err
	}
	rep.finish()
	return rep, nil
}

func (r *Report) finish() {
	sort.SliceStable(r.Items, func(i, j int) bool {
		a, b := r.Items[i], r.Items[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
	r.Results = nil
	for _, it := range r.Items {
		r.Results = append(r.Results, Evaluate(it)...)
	}
	sort.SliceStable(r.Results, func(i, j int) bool {
		a, b := r.Results[i], r.Results[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	sort.SliceStable(r.Skipped, func(i, j int) bool {
		a, b := r.Skipped[i], r.Skipped[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
}

func (r *Report) scanFile(abs, rel string, size int64) {
	ext := strings.ToLower(filepath.Ext(rel))
	if keystoreExts[ext] {
		r.Skipped = append(r.Skipped, Skip{Path: rel, Reason: "keystore (" + ext + ") not opened; it may hold private keys"})
		return
	}
	crypto := cryptoExts[ext]
	limit := int64(maxTextFile)
	if crypto {
		limit = maxCryptoFile
	}
	if size > limit {
		if crypto {
			r.Skipped = append(r.Skipped, Skip{Path: rel, Reason: fmt.Sprintf("larger than %d MiB, not read", limit>>20)})
		}
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if crypto {
			r.Skipped = append(r.Skipped, Skip{Path: rel, Reason: "unreadable: " + shortErr(err)})
		}
		return
	}
	hasPEM := bytes.Contains(data, pemBegin)
	if !crypto {
		// Other files are only searched for PEM blocks, and only if they look
		// like text.
		if !hasPEM || isBinary(data) {
			return
		}
	}
	r.FilesScanned++
	switch {
	case hasPEM:
		r.scanPEM(data, rel, crypto)
	case crypto:
		r.scanBare(data, rel, ext)
	}
}

func isBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// dedent strips leading blanks and trailing CRs from every line so PEM blocks
// indented inside YAML or heredocs still decode. Line numbers are unchanged.
func dedent(data []byte) []byte {
	lines := bytes.Split(data, []byte("\n"))
	for i, l := range lines {
		l = bytes.TrimLeft(l, " \t")
		lines[i] = bytes.TrimRight(l, "\r")
	}
	return bytes.Join(lines, []byte("\n"))
}

// scanPEM decodes every PEM block in data. A malformed block is reported as
// not assessed only when report is true, that is for files with a certificate
// or key extension; in other text files (source, docs) a lone BEGIN marker is
// usually prose or a string literal.
func (r *Report) scanPEM(data []byte, rel string, report bool) {
	data = dedent(data)
	rest := data
	off := 0
	for {
		idx := bytes.Index(rest, pemBegin)
		if idx < 0 {
			return
		}
		line := 1 + bytes.Count(data[:off+idx], []byte("\n"))
		block, next := pem.Decode(rest[idx:])
		if block == nil {
			if report {
				r.Skipped = append(r.Skipped, Skip{Path: rel, Line: line, Reason: "PEM block is truncated or malformed"})
			}
			rest = rest[idx+len(pemBegin):]
			off += idx + len(pemBegin)
			continue
		}
		consumed := len(rest[idx:]) - len(next)
		it, sk := handleBlock(block, rel, line)
		if it != nil {
			r.Items = append(r.Items, *it)
		}
		if sk != nil {
			r.Skipped = append(r.Skipped, *sk)
		}
		rest = next
		off += idx + consumed
	}
}

// scanBare handles files with a crypto extension and no PEM markers: DER, or
// an OpenSSH public key line.
func (r *Report) scanBare(data []byte, rel, ext string) {
	if ext == ".pub" && !isBinary(data) {
		keys := parseSSHPublicLines(data)
		for _, k := range keys {
			r.Items = append(r.Items, pubItem(k.Alg, rel, k.Line, "openssh"))
		}
		if len(keys) > 0 {
			return
		}
	}
	if c, err := x509.ParseCertificate(data); err == nil {
		r.Items = append(r.Items, certItem(c, rel, 0, "der"))
		return
	}
	if l, err := x509.ParseRevocationList(data); err == nil {
		r.Items = append(r.Items, crlItem(l, rel, 0, "der"))
		return
	}
	if a, ok := parsePrivateDER(data, ""); ok {
		clear(data)
		r.Items = append(r.Items, privItem(a, false, rel, 0, "der"))
		return
	}
	if isEncryptedPKCS8(data) {
		r.Items = append(r.Items, privItem(unknownAlg, true, rel, 0, "der"))
		return
	}
	if a, err := parsePublicDER(data, ""); err == nil {
		r.Items = append(r.Items, pubItem(a, rel, 0, "der"))
		return
	}
	r.Skipped = append(r.Skipped, Skip{Path: rel, Reason: "not recognised as PEM, DER certificate, CRL, or key"})
}

var oidPBES2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}

// isEncryptedPKCS8 reports whether der is an EncryptedPrivateKeyInfo (PKCS #8
// with a PBES2 wrapper). Only the outer algorithm identifier is read.
func isEncryptedPKCS8(der []byte) bool {
	var e struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}
	rest, err := asn1.Unmarshal(der, &e)
	defer clear(e.Data)
	return err == nil && len(rest) == 0 && e.Algo.Algorithm.Equal(oidPBES2)
}
