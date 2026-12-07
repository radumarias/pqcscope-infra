// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package rules is the catalogue of rules implemented so far. Detectors refer
// to rules by the ID constants; the SARIF writer lists every rule here.
//
// Every rule carries the sources its wording and thresholds rest on. A rule
// without a citable vendor page is not added.
package rules

// Rule describes one detection rule.
type Rule struct {
	ID          string
	Surface     string
	Title       string
	Description string
	Severity    string // info, low, medium, high, critical
	Priority    string // hndl, signatures, ...
	Sources     []string
}

// Rule ids.
const (
	NginxClassicalOnly = "nginx-ssl-ecdh-curve-classical-only"
	NginxHybridRemoved = "nginx-ssl-ecdh-curve-hybrid-removed"
	SSHClassicalOnly   = "openssh-kex-algorithms-classical-only"
	SSHHybridRemoved   = "openssh-kex-algorithms-hybrid-removed"
)

const (
	srcNginxBlog  = "https://blog.nginx.org/blog/pqc-nginx"
	srcNginxDocs  = "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve"
	srcSSH100     = "https://www.openssh.com/txt/release-10.0"
	srcSSH99      = "https://www.openssh.com/txt/release-9.9"
	srcSSH90      = "https://www.openssh.com/txt/release-9.0"
	srcNISTIR8547 = "NIST IR 8547 (final, 27 Oct 2026): quantum-vulnerable key establishment deprecated after 2030, disallowed after 2035"
)

var all = []Rule{
	{
		ID:      NginxClassicalOnly,
		Surface: "nginx",
		Title:   "nginx ssl_ecdh_curve lists no ML-KEM hybrid group",
		Description: "An explicit ssl_ecdh_curve list replaces the OpenSSL default group list. A list with only classical groups (X25519, P-256, P-384, ...) " +
			"leaves out X25519MLKEM768, so hybrid post-quantum key exchange is not offered. The groups are classically secure but quantum-vulnerable; " +
			"recorded traffic is exposed to harvest-now-decrypt-later.",
		Severity: "high",
		Priority: "hndl",
		Sources:  []string{srcNginxBlog, srcNginxDocs, srcNISTIR8547},
	},
	{
		ID:          NginxHybridRemoved,
		Surface:     "nginx",
		Title:       "nginx ssl_ecdh_curve removes an ML-KEM hybrid group",
		Description: "An ssl_ecdh_curve entry with a removal prefix names an ML-KEM hybrid group, switching hybrid post-quantum key exchange off.",
		Severity:    "high",
		Priority:    "hndl",
		Sources:     []string{srcNginxBlog, srcNISTIR8547},
	},
	{
		ID:      SSHClassicalOnly,
		Surface: "openssh",
		Title:   "OpenSSH KexAlgorithms lists no hybrid post-quantum key exchange",
		Description: "An explicit KexAlgorithms list replaces the OpenSSH defaults. A list with only classical key exchange (curve25519-sha256, ecdh-sha2-*, diffie-hellman-*) " +
			"leaves out mlkem768x25519-sha256 and sntrup761x25519-sha512, so hybrid post-quantum key exchange is not offered. " +
			"Recorded sessions are exposed to harvest-now-decrypt-later.",
		Severity: "high",
		Priority: "hndl",
		Sources:  []string{srcSSH100, srcSSH99, srcSSH90, srcNISTIR8547},
	},
	{
		ID:          SSHHybridRemoved,
		Surface:     "openssh",
		Title:       "OpenSSH KexAlgorithms removes a hybrid post-quantum key exchange",
		Description: "A KexAlgorithms list with the '-' prefix removes a hybrid post-quantum key exchange from the OpenSSH defaults.",
		Severity:    "high",
		Priority:    "hndl",
		Sources:     []string{srcSSH100, srcSSH99, srcNISTIR8547},
	},
}

// All returns the rules in a stable order.
func All() []Rule {
	out := make([]Rule, len(all))
	copy(out, all)
	return out
}

// ByID returns the rule with the given id.
func ByID(id string) (Rule, bool) {
	for _, r := range all {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
