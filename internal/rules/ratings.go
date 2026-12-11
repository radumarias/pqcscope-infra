// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

// Rating pseudo-rule ids. Detectors emit them as results so ratings travel
// the same path as findings; the scanner moves them into Stats.Ratings before
// any report or severity gate sees them. They are not in the catalogue.
const (
	RatingPQOn        = "rating-pq-on"
	RatingPQAvailable = "rating-pq-available"
)

// IsRating reports whether id is a rating pseudo-rule.
func IsRating(id string) bool { return id == RatingPQOn || id == RatingPQAvailable }

// Stack-pinning rules (I2).
const (
	GoModTLSMLKEMDisabled = "go-mod-godebug-tlsmlkem-disabled"
	GoModBefore124        = "go-mod-go-version-before-1.24"
	ImageOpenSSLBefore35  = "container-base-image-openssl-before-3.5"
	ImageGolangBefore124  = "container-golang-image-before-1.24"
)

const (
	srcGoDebug    = "https://go.dev/doc/godebug"
	srcGo124      = "https://go.dev/doc/go1.24#cryptotlspkgcryptotls"
	srcOpenSSL35  = "https://openssl-library.org/news/openssl-3.5-notes/"
	srcAlpine322  = "https://alpinelinux.org/posts/Alpine-3.22.0-released.html"
	srcDebianPkgs = "https://packages.debian.org/search?keywords=openssl"
	srcUbuntuPkgs = "https://launchpad.net/ubuntu/+source/openssl"
)

func init() {
	all = append(all,
		Rule{ID: GoModTLSMLKEMDisabled, Surface: "stack", Severity: "high", Priority: "hndl",
			Title: "go.mod sets godebug tlsmlkem=0",
			Description: "A godebug tlsmlkem=0 line in the main module's go.mod turns off X25519MLKEM768 in crypto/tls for the program, so every TLS session " +
				"uses a classical, quantum-vulnerable key exchange exposed to harvest-now-decrypt-later.",
			Sources: []string{srcGoDebug, srcGo124, srcNISTIR8547}},
		Rule{ID: GoModBefore124, Surface: "stack", Severity: "medium", Priority: "hndl",
			Title: "go.mod go version is below 1.24, so crypto/tls defaults to tlsmlkem=0",
			Description: "GODEBUG defaults follow the main module's go line. Below go 1.24, tlsmlkem defaults to 0 even when the program is built with a newer toolchain, " +
				"so crypto/tls does not offer X25519MLKEM768. Libraries are unaffected: only a main module's go.mod counts.",
			Sources: []string{srcGoDebug, srcGo124, srcNISTIR8547}},
		Rule{ID: ImageOpenSSLBefore35, Surface: "stack", Severity: "medium", Priority: "hndl",
			Title: "Container base image ships OpenSSL older than 3.5",
			Description: "The pinned base image (alpine before 3.22, Debian before trixie, Ubuntu before 25.10) ships an OpenSSL without ML-KEM. Servers that link the system " +
				"OpenSSL (nginx, HAProxy, Apache httpd, OpenVPN, PostgreSQL, ...) cannot negotiate X25519MLKEM768 whatever their configuration says.",
			Sources: []string{srcOpenSSL35, srcAlpine322, srcDebianPkgs, srcUbuntuPkgs, srcNISTIR8547}},
		Rule{ID: ImageGolangBefore124, Surface: "stack", Severity: "medium", Priority: "hndl",
			Title:       "golang build image is older than 1.24",
			Description: "A golang image before 1.24 builds programs whose crypto/tls has no X25519MLKEM768.",
			Sources:     []string{srcGo124, srcNISTIR8547}},
	)
}
