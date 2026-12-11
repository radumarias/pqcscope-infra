// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package tlsgroups classifies an OpenSSL-style TLS key-exchange group list.
//
// The list syntax is the one nginx passes to OpenSSL for ssl_ecdh_curve:
// groups are separated by ':'; OpenSSL 3.5 adds '/' between priority tiers,
// a '?' prefix (ignore the group if unknown), a '*' prefix (send a key share)
// and a '-' prefix (remove the group). See
// https://blog.nginx.org/blog/pqc-nginx for the syntax in use with nginx.
//
// The classifier prefers misses over noise: a list is reported only when
// every group in it is one it recognises, and none of them is an ML-KEM
// hybrid.
package tlsgroups

import (
	"regexp"
	"strings"

	"github.com/radumarias/pqcscope-common/oid"
)

// Outcome is the classification of a group list.
type Outcome int

const (
	// Silent means nothing should be reported: the list has a hybrid group,
	// defers to the library defaults, contains something unrecognised, or is
	// a template placeholder.
	Silent Outcome = iota
	// ClassicalOnly means the list names only classical groups (or only the
	// obsolete draft Kyber group) and no ML-KEM hybrid.
	ClassicalOnly
	// HybridRemoved means the list explicitly removes an ML-KEM hybrid group.
	HybridRemoved
	// HybridOffered means the list names an ML-KEM hybrid group: the
	// setting is rated pq-on. Nothing is reported as a finding.
	HybridOffered
)

// Result is what Classify found.
type Result struct {
	Outcome Outcome
	// Group is the group to blame: the first classical group in the list for
	// ClassicalOnly, the removed hybrid for HybridRemoved.
	Group string
	// Algorithm is a display name for Group (for example "P-256") and OID its
	// dotted OID when pqcscope-common knows one.
	Algorithm string
	OID       string
	// DraftKyber is true when the list names only the pre-standard draft
	// Kyber group in place of a hybrid.
	DraftKyber bool
}

var classicalRE = regexp.MustCompile(`^(x25519|x448|prime256v1|secp256r1|secp384r1|secp521r1|p-?(256|384|521)|nistp(256|384|521)|secp256k1|ffdhe(2048|3072|4096|6144|8192)|brainpoolp(256|384|512)r1)$`)

// IsTemplate reports whether s looks like a template placeholder or shell
// variable. Such values are never classified.
func IsTemplate(s string) bool {
	return strings.ContainsAny(s, "${}<>%`") || strings.Contains(s, "{{")
}

// Classify classifies list. It never panics and is linear in len(list).
func Classify(list string) Result {
	if IsTemplate(list) {
		return Result{}
	}
	toks := strings.FieldsFunc(list, func(r rune) bool {
		return r == ':' || r == ',' || r == '/' || r == ' ' || r == '\t'
	})
	if len(toks) == 0 {
		return Result{}
	}
	var (
		firstClassical string
		draft          string
		removedHybrid  string
		firstHybrid    string
		hybridOffered  bool
		defaults       bool
		unknown        bool
	)
	for _, raw := range toks {
		removed := strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "!")
		name := strings.TrimLeft(raw, "-!?*")
		low := strings.ToLower(name)
		switch {
		case low == "":
			continue
		case low == "default" || low == "auto" || low == "all":
			defaults = true
		case strings.Contains(low, "mlkem"):
			if removed {
				if removedHybrid == "" {
					removedHybrid = name
				}
			} else {
				if !hybridOffered {
					firstHybrid = name
				}
				hybridOffered = true
			}
		case strings.Contains(low, "kyber"):
			if !removed && draft == "" {
				draft = name
			}
		case classicalRE.MatchString(low):
			if !removed && firstClassical == "" {
				firstClassical = name
			}
		default:
			unknown = true
		}
	}
	// An explicit removal of a hybrid group is certain, even next to DEFAULT.
	if removedHybrid != "" && !hybridOffered {
		a, o := describe(removedHybrid)
		return Result{Outcome: HybridRemoved, Group: removedHybrid, Algorithm: a, OID: o}
	}
	if hybridOffered && !unknown && removedHybrid == "" {
		return Result{Outcome: HybridOffered, Group: firstHybrid, Algorithm: firstHybrid}
	}
	if hybridOffered || defaults || unknown {
		return Result{}
	}
	switch {
	case firstClassical != "":
		a, o := describe(firstClassical)
		return Result{Outcome: ClassicalOnly, Group: firstClassical, Algorithm: a, OID: o, DraftKyber: draft != ""}
	case draft != "":
		return Result{Outcome: ClassicalOnly, Group: draft, Algorithm: draft, DraftKyber: true}
	}
	return Result{}
}

func describe(group string) (algorithm, dotted string) {
	if d, ok := oid.Lookup(group); ok {
		switch d {
		case oid.X25519:
			return "X25519", d
		case oid.X448:
			return "X448", d
		case oid.P256:
			return "P-256", d
		case oid.P384:
			return "P-384", d
		case oid.P521:
			return "P-521", d
		}
		return group, d
	}
	return group, ""
}
