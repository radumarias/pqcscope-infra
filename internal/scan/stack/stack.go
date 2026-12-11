// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package stack reads pinned runtime versions (go.mod, Dockerfile FROM
// lines) and rates whether the runtime can negotiate hybrid post-quantum key
// exchange by default (roadmap item I2).
//
// Only versions with a documented OpenSSL or Go release behind them are
// rated; an unpinned tag (latest, a variable, a digest only) or an image not
// in the table is left alone.
package stack

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/verdict"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
)

// IsGoMod and IsDockerfile classify by base name.
func IsGoMod(base string) bool { return base == "go.mod" }

// IsDockerfile reports Dockerfile, Containerfile, Dockerfile.* and *.dockerfile.
func IsDockerfile(base string) bool {
	b := strings.ToLower(base)
	return b == "dockerfile" || b == "containerfile" || strings.HasPrefix(b, "dockerfile.") || strings.HasSuffix(b, ".dockerfile")
}

var (
	goLine      = regexp.MustCompile("^go\\s+(\\d+)\\.(\\d+)")
	tlsmlkemSet = regexp.MustCompile("tlsmlkem\\s*=\\s*([01])")
)

const goFix = "Set the go line to 1.24 or later (or add godebug tlsmlkem=1) and rebuild with Go 1.24+. Source: https://go.dev/doc/godebug"

// GoMod rates a go.mod file.
func GoMod(file string, src []byte) []result.Result {
	var out []result.Result
	goN, goVer, inGodebug := 0, "", false
	major, minor := 0, 0
	mlkem, mlkemLine := "", 0
	for _, l := range tlsfind.Lines(src, "/") {
		t := l.Text
		if m := goLine.FindStringSubmatch(t); m != nil {
			major, _ = strconv.Atoi(m[1])
			minor, _ = strconv.Atoi(m[2])
			goN, goVer = l.N, strings.Fields(t)[1]
		}
		switch {
		case strings.HasPrefix(t, "godebug ("):
			inGodebug = true
		case inGodebug && t == ")":
			inGodebug = false
		case strings.HasPrefix(t, "godebug ") || inGodebug:
			if m := tlsmlkemSet.FindStringSubmatch(t); m != nil {
				mlkem, mlkemLine = m[1], l.N
			}
		}
	}
	switch {
	case mlkem == "0":
		out = append(out, build(rules.GoModTLSMLKEMDisabled, file, mlkemLine, "go.mod godebug tlsmlkem=0", "",
			"go.mod sets godebug tlsmlkem=0: crypto/tls in this program never offers X25519MLKEM768, so TLS sessions use a classical, quantum-vulnerable key exchange exposed to harvest-now-decrypt-later.",
			"Remove godebug tlsmlkem=0. Source: https://go.dev/doc/godebug"))
	case goN > 0 && (major < 1 || (major == 1 && minor < 24)) && mlkem != "1":
		out = append(out, build(rules.GoModBefore124, file, goN, "go.mod go "+goVer, "",
			"go.mod's go line is "+goVer+": GODEBUG defaults follow it, so tlsmlkem defaults to 0 and crypto/tls does not offer X25519MLKEM768 even with a newer toolchain (main modules only).", goFix))
	case goN > 0:
		out = append(out, rating(file, goN, "go.mod go "+goVer, ""))
	}
	return out
}

type image struct{ name, tag string }

// table: base image -> tags that ship OpenSSL 3.5 or later.
func openSSLRating(img image) (ok, known bool) {
	t := strings.ToLower(img.tag)
	switch img.name {
	case "alpine":
		if maj, min, ok := version(t); ok {
			return maj > 3 || (maj == 3 && min >= 22), true
		}
		if strings.HasPrefix(t, "edge") {
			return true, true
		}
	case "debian":
		for _, n := range []string{"trixie", "13", "forky", "14"} {
			if t == n || strings.HasPrefix(t, n+"-") || strings.HasPrefix(t, n+".") {
				return true, true
			}
		}
		for _, n := range []string{"bookworm", "12", "bullseye", "11", "buster", "10"} {
			if t == n || strings.HasPrefix(t, n+"-") || strings.HasPrefix(t, n+".") {
				return false, true
			}
		}
	case "ubuntu":
		for _, n := range []string{"25.10", "questing", "26.04", "resolute"} {
			if t == n || strings.HasPrefix(t, n+"-") {
				return true, true
			}
		}
		for _, n := range []string{"25.04", "plucky", "24.10", "oracular", "24.04", "noble", "22.04", "jammy", "20.04", "focal"} {
			if t == n || strings.HasPrefix(t, n+"-") {
				return false, true
			}
		}
	}
	return false, false
}

func version(t string) (int, int, bool) {
	p := strings.SplitN(strings.SplitN(t, "-", 2)[0], ".", 3)
	if len(p) < 2 {
		return 0, 0, false
	}
	a, e1 := strconv.Atoi(p[0])
	b, e2 := strconv.Atoi(p[1])
	return a, b, e1 == nil && e2 == nil
}

const imageFix = "Move to a base image with OpenSSL 3.5 or later (alpine 3.22+, debian:trixie, ubuntu 25.10+) so servers that link the system OpenSSL can offer X25519MLKEM768. " +
	"Source: https://openssl-library.org/news/openssl-3.5-notes/"

const golangFix = "Build with golang:1.24 or later. Source: https://go.dev/doc/go1.24#cryptotlspkgcryptotls"

// Dockerfile rates the FROM lines of a Dockerfile.
func Dockerfile(file string, src []byte) []result.Result {
	var out []result.Result
	for _, l := range tlsfind.Lines(src, "#") {
		f := strings.Fields(l.Text)
		if len(f) < 2 || !strings.EqualFold(f[0], "FROM") {
			continue
		}
		ref := f[1]
		if strings.HasPrefix(ref, "--") && len(f) > 2 { // FROM --platform=... image
			ref = f[2]
		}
		if strings.ContainsAny(ref, "$") {
			continue
		}
		ref = strings.SplitN(ref, "@", 2)[0]
		name, tag, ok := strings.Cut(ref, ":")
		if !ok || tag == "" || tag == "latest" {
			continue
		}
		name = strings.TrimPrefix(strings.TrimPrefix(name, "docker.io/"), "library/")
		img := image{name: name, tag: tag}
		api := "FROM " + ref
		if name == "golang" {
			if maj, min, ok := version(tag); ok {
				if maj == 1 && min < 24 {
					out = append(out, build(rules.ImageGolangBefore124, file, l.N, api, ref,
						"Build image "+ref+" has a Go toolchain older than 1.24, whose crypto/tls has no X25519MLKEM768; programs built here use classical, quantum-vulnerable key exchange.", golangFix))
				} else {
					out = append(out, rating(file, l.N, api, ref))
				}
			}
			continue
		}
		if good, known := openSSLRating(img); known {
			if good {
				out = append(out, rating(file, l.N, api, ref))
			} else {
				out = append(out, build(rules.ImageOpenSSLBefore35, file, l.N, api, ref,
					"Base image "+ref+" ships OpenSSL older than 3.5, which has no ML-KEM: servers linking the system OpenSSL cannot offer X25519MLKEM768 whatever their configuration says.", imageFix))
			}
		}
	}
	return out
}

func build(rule, file string, line int, api, value, msg, fix string) result.Result {
	r := tlsfind.Build(rule, file, line, 1, api, value, "", msg, fix)
	r.Algorithm = "ECDHE"
	return r
}

func rating(file string, line int, api, _ string) result.Result {
	r := tlsfind.Build(rules.RatingPQAvailable, file, line, 1, api, "", "", "", "")
	r.Verdict, r.Category = verdict.Acceptable, category.Acceptable
	return r
}
