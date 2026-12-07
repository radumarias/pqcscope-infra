// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package tfscan

import "strings"

// Policy is one predefined Elastic Load Balancing security policy as AWS
// documents it. The table below is copied from the "Key exchange groups by
// policy" tables of the ALB and NLB security-policy pages (read 7 Dec 2026):
//
//	https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
//	https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
//
// A policy is post-quantum when its documented group list holds an ML-KEM
// hybrid or ML-KEM group (X25519MLKEM768, SecP256r1MLKEM768,
// SecP384r1MLKEM1024 or MLKEM1024). Names are never guessed: a name that is
// not in this table is handled by PolicyFor's naming-convention fallback and
// the finding says so.
type Policy struct {
	Name        string
	Family      string   // tls, fips, rfc9151, cnsa2 or fs (the doc's section)
	Groups      []string // documented key exchange groups; empty when the page lists none
	BackendOnly bool     // the page says it cannot be selected on a listener
}

// PQ reports whether the documented groups include an ML-KEM group.
func (p Policy) PQ() bool {
	for _, g := range p.Groups {
		if strings.Contains(strings.ToLower(g), "mlkem") {
			return true
		}
	}
	return false
}

// Recommended policies, from the ALB page: "AWS recommends implementing the
// new post-quantum TLS (PQ-TLS) based security policy
// ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 or
// ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09".
const (
	RecommendedPQPolicy     = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
	RecommendedFIPSPQPolicy = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"
	// DefaultPolicy is what the provider uses when ssl_policy is unset
	// (aws_lb_listener docs: "Default is ELBSecurityPolicy-2016-08").
	DefaultPolicy = "ELBSecurityPolicy-2016-08"
)

var policies = []Policy{
	{Name: "ELBSecurityPolicy-2015-05", Family: "tls", Groups: []string{}},
	{Name: "ELBSecurityPolicy-2016-08", Family: "tls", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-FS-1-1-2019-08", Family: "fs", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-FS-1-2-2019-08", Family: "fs", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-FS-1-2-Res-2019-08", Family: "fs", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-FS-1-2-Res-2020-10", Family: "fs", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-FS-2018-06", Family: "fs", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS-1-1-2017-01", Family: "tls", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS-1-2-2017-01", Family: "tls", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS-1-2-Ext-2018-06", Family: "tls", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-0-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", Family: "tls", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-1-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07", Family: "cnsa2", Groups: []string{"MLKEM1024", "secp384r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07", Family: "cnsa2", Groups: []string{"MLKEM1024", "secp384r1"}, BackendOnly: true},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09", Family: "tls", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09", Family: "tls", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09", Family: "tls", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1", "secp256r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1", "secp256r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1", "secp256r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1", "secp256r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Res-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", Family: "tls", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-3-2021-06", Family: "tls", Groups: []string{"x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", Family: "cnsa2", Groups: []string{"MLKEM1024", "secp384r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04", Family: "fips", Groups: []string{"secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09", Family: "fips", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09", Family: "tls", Groups: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
	{Name: "ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07", Family: "rfc9151", Groups: []string{"secp384r1"}},
}

var policyIndex = func() map[string]Policy {
	m := make(map[string]Policy, len(policies))
	for _, p := range policies {
		m[p.Name] = p
	}
	return m
}()

// PolicyFor looks a policy name up. known is false for a name that is not in
// the documented table; pq then follows the documented naming convention ("PQ
// in the name" means hybrid post-quantum key exchange) and nothing else.
func PolicyFor(name string) (p Policy, known, pq bool) {
	if p, ok := policyIndex[name]; ok {
		return p, true, p.PQ()
	}
	return Policy{Name: name}, false, strings.Contains(name, "-PQ-")
}

// IsELBPolicyName reports whether name looks like an ELB predefined policy.
func IsELBPolicyName(name string) bool { return strings.HasPrefix(name, "ELBSecurityPolicy-") }

// PolicyCount is the number of documented policies in the table.
func PolicyCount() int { return len(policies) }
