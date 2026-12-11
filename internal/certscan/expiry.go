// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package certscan

import (
	"fmt"
	"os"
	"time"

	"github.com/radumarias/pqcscope-common/category"
	"github.com/radumarias/pqcscope-common/verdict"
)

// Expiry rule ids.
const (
	RuleExpired      = "cert-expired"
	RuleExpiringSoon = "cert-expiring-soon"
)

// ExpiringWindow is how close to its not-after date a certificate is reported
// as expiring soon.
const ExpiringWindow = 30 * 24 * time.Hour

// Now is the scan's clock. PQCSCOPE_INFRA_NOW (RFC 3339, for example
// 2026-12-11T00:00:00Z) pins it, so a scan or a test is reproducible.
var Now = func() time.Time {
	if v := os.Getenv("PQCSCOPE_INFRA_NOW"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t
		}
	}
	return time.Now()
}

func init() {
	allRules = append(allRules,
		Rule{
			ID:          RuleExpired,
			Surface:     "certificates",
			Title:       "Certificate has expired",
			Description: "The certificate's not-after date has passed. An expired certificate in the tree is either dead material to remove or a sign that something still ships it. Operational, not a quantum finding.",
			Severity:    "low",
			Priority:    "inventory",
			Sources:     []string{"RFC 5280 section 4.1.2.5 (validity): https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5"},
		},
		Rule{
			ID:          RuleExpiringSoon,
			Surface:     "certificates",
			Title:       "Certificate expires within 30 days",
			Description: "The certificate's not-after date is within 30 days of the scan. Renewal is a chance to re-issue on a key that is not ECDSA P-256 and with a lifetime that ends before 2030.",
			Severity:    "info",
			Priority:    "inventory",
			Sources:     []string{"RFC 5280 section 4.1.2.5 (validity): https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5"},
		},
	)
}

// Check is one validity finding, for detectors outside this package (TLS
// Secrets) that share the certificate rules.
type Check struct {
	RuleID, Severity, Message, Recommendation string
	Verdict                                   verdict.Verdict
	Category                                  category.Category
}

// ValidityChecks returns the expiry checks for any certificate and, when the
// key is classical, the NIST IR 8547 not-after checks. algorithm names the key
// in messages.
func ValidityChecks(notAfter time.Time, algorithm string, classical bool) []Check {
	if notAfter.IsZero() {
		return nil
	}
	var out []Check
	if classical {
		if c, ok := nistCheck(notAfter, algorithm); ok {
			out = append(out, c)
		}
	}
	if c, ok := expiryCheck(notAfter, Now()); ok {
		out = append(out, c)
	}
	return out
}

func nistCheck(notAfter time.Time, algorithm string) (Check, bool) {
	qv := "classically secure, quantum-vulnerable"
	switch {
	case !notAfter.Before(notAfterAfter2035):
		return Check{RuleNIST2035, "high",
			fmt.Sprintf("Certificate valid until %s, after 2035 when NIST IR 8547 disallows %s. The algorithm is %s.", notAfter.UTC().Format("2006-01-02"), algorithm, qv),
			"Shorten the lifetime to end before 2031 and plan a post-quantum replacement. Source: " + SourceNIST,
			verdict.Broken, category.QuantumVulnerable}, true
	case !notAfter.Before(notAfterAfter2030):
		return Check{RuleNIST2030, "medium",
			fmt.Sprintf("Certificate valid until %s, after 2030 when NIST IR 8547 deprecates %s. The algorithm is %s.", notAfter.UTC().Format("2006-01-02"), algorithm, qv),
			"Shorten the lifetime to end by 2030 or plan a post-quantum replacement. Source: " + SourceNIST,
			verdict.Broken, category.QuantumVulnerable}, true
	}
	return Check{}, false
}

func expiryCheck(notAfter, now time.Time) (Check, bool) {
	day := notAfter.UTC().Format("2006-01-02")
	switch {
	case now.After(notAfter):
		return Check{RuleExpired, "low",
			fmt.Sprintf("Certificate expired on %s.", day),
			"Remove the expired certificate from the repository, or renew it on a key that is not ECDSA P-256 and plan ML-DSA.",
			verdict.Broken, category.Acceptable}, true
	case notAfter.Sub(now) <= ExpiringWindow:
		return Check{RuleExpiringSoon, "info",
			fmt.Sprintf("Certificate expires on %s, within 30 days.", day),
			"Renew it; use the renewal to move off ECDSA P-256 and keep the lifetime short of 2030.",
			verdict.Acceptable, category.Acceptable}, true
	}
	return Check{}, false
}

// RulePriority returns the priority of a certificate rule, for detectors that
// report ValidityChecks.
func RulePriority(id string) string {
	for _, r := range allRules {
		if r.ID == id {
			return r.Priority
		}
	}
	return ""
}
