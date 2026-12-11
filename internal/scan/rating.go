// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"sort"
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
)

// Rating values (roadmap item I2).
const (
	PQOn          = "pq-on"          // an explicit group list offers an ML-KEM hybrid
	PQAvailable   = "pq-available"   // no override, and the pinned stack's defaults offer a hybrid
	ClassicalOnly = "classical-only" // the setting or stack cannot negotiate a hybrid
)

// Rating is a capability rating for one group-list setting or pinned stack.
// Ratings are not findings: they have no severity and never affect
// --fail-on. pq-on and pq-available ratings come from detectors; a
// classical-only rating mirrors a finding.
type Rating struct {
	File    string
	Line    int
	Surface string // nginx, openssh, haproxy, ..., stack
	Setting string // directive or key, e.g. ssl_ecdh_curve, go.mod go
	Value   string
	Rating  string
	RuleID  string // the finding behind a classical-only rating
}

// splitRatings moves rating pseudo-results out of rs.
func splitRatings(rs []result.Result) (findings []result.Result, ratings []Rating) {
	for _, r := range rs {
		if !rules.IsRating(r.RuleID) {
			findings = append(findings, r)
			continue
		}
		rating := PQOn
		if r.RuleID == rules.RatingPQAvailable {
			rating = PQAvailable
		}
		ratings = append(ratings, Rating{File: r.File, Line: r.Line, Surface: surfaceOf(r.API), Setting: r.API, Value: r.Algorithm, Rating: rating})
	}
	return findings, ratings
}

// RatingsFrom derives classical-only ratings from findings whose rule means
// the setting cannot negotiate a hybrid key exchange.
func RatingsFrom(rs []result.Result) []Rating {
	var out []Rating
	for _, r := range rs {
		if !classicalRule(r.RuleID) {
			continue
		}
		val := r.Algorithm
		if val == "ECDHE" {
			val = ""
		}
		out = append(out, Rating{File: r.File, Line: r.Line, Surface: strings.SplitN(r.RuleID, "-", 2)[0], Setting: r.API, Value: val, Rating: ClassicalOnly, RuleID: r.RuleID})
	}
	return out
}

func classicalRule(id string) bool {
	for _, s := range []string{"-classical-only", "-hybrid-removed", "-below-tls13", "-no-tls13", "-disabled-protocols-tls13",
		"-ikev1-no-pq-key-exchange", "-no-preshared-key", "-tlsmlkem-disabled", "-before-1.24", "-openssl-before-3.5"} {
		if strings.HasSuffix(id, s) {
			return true
		}
	}
	return false
}

func surfaceOf(api string) string {
	switch {
	case strings.HasPrefix(api, "go.mod") || strings.HasPrefix(api, "FROM"):
		return "stack"
	case strings.EqualFold(api, "KexAlgorithms"):
		return "openssh"
	case api == "ssl_ecdh_curve":
		return "nginx"
	}
	return strings.SplitN(api, " ", 2)[0]
}

// SortRatings orders ratings by file, line and rating.
func SortRatings(rs []Rating) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].File != rs[j].File {
			return rs[i].File < rs[j].File
		}
		if rs[i].Line != rs[j].Line {
			return rs[i].Line < rs[j].Line
		}
		return rs[i].Rating < rs[j].Rating
	})
}
