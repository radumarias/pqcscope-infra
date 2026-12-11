// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

// Rule ids for the reverse-proxy, web-server and configuration-management
// surfaces added in week 4. They join the catalogue in init so the SARIF
// writer lists them with the others.
const (
	HAProxyCurvesClassical = "haproxy-curves-classical-only"
	HAProxyCurvesRemoved   = "haproxy-curves-hybrid-removed"
	HAProxyMaxBelow13      = "haproxy-ssl-max-ver-below-tls13"
	ApacheGroupsClassical  = "apache-openssl-groups-classical-only"
	ApacheGroupsRemoved    = "apache-openssl-groups-hybrid-removed"
	ApacheNoTLS13          = "apache-sslprotocol-no-tls13"
	CaddyCurvesClassical   = "caddy-tls-curves-classical-only"
	CaddyMaxBelow13        = "caddy-tls-protocols-below-tls13"
	EnvoyCurvesClassical   = "envoy-ecdh-curves-classical-only"
	EnvoyCurvesRemoved     = "envoy-ecdh-curves-hybrid-removed"
	EnvoyMaxBelow13        = "envoy-tls-max-version-below-tls13"
	AnsibleGroupsClassical = "ansible-tls-groups-classical-only"
	AnsibleGroupsRemoved   = "ansible-tls-groups-hybrid-removed"
	AnsibleKexClassical    = "ansible-ssh-kex-classical-only"
	AnsibleKexRemoved      = "ansible-ssh-kex-hybrid-removed"
)

const (
	srcHAProxyCurves = "https://docs.haproxy.org/3.2/configuration.html#3.1-ssl-default-bind-curves"
	srcHAProxyBind   = "https://docs.haproxy.org/3.2/configuration.html#5.1-curves"
	srcHAProxyMaxVer = "https://docs.haproxy.org/3.2/configuration.html#5.1-ssl-max-ver"
	srcApacheConfCmd = "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslopensslconfcmd"
	srcApacheProto   = "https://httpd.apache.org/docs/2.4/mod/mod_ssl.html#sslprotocol"
	srcOpenSSLConf   = "https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/"
	srcCaddyTLS      = "https://caddyserver.com/docs/caddyfile/directives/tls"
	srcCaddyJSON     = "https://caddyserver.com/docs/json/apps/http/servers/tls_connection_policies/"
	srcGoTLS124      = "https://go.dev/doc/go1.24#cryptotlspkgcryptotls"
	srcEnvoyTLS      = "https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto"
	srcTLSMLKEM      = "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"
	srcAnsibleLine   = "https://docs.ansible.com/ansible/latest/collections/ansible/builtin/lineinfile_module.html"
	srcDevSecSSH     = "https://github.com/dev-sec/ansible-collection-hardening/tree/master/roles/ssh_hardening"
)

const below13 = " rules out TLS 1.3, and hybrid ML-KEM key exchange (X25519MLKEM768) is defined for TLS 1.3 only, so every session uses a classical, " +
	"quantum-vulnerable key exchange exposed to harvest-now-decrypt-later."

func init() {
	all = append(all,
		Rule{ID: HAProxyCurvesClassical, Surface: "haproxy", Severity: "high", Priority: "hndl",
			Title: "HAProxy curves list names no ML-KEM hybrid group",
			Description: "ssl-default-bind-curves, ssl-default-server-curves or a bind/server 'curves' keyword replaces the OpenSSL default group list. " +
				"A list with only classical groups leaves out X25519MLKEM768; the groups are classically secure but quantum-vulnerable, and recorded traffic is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcHAProxyCurves, srcHAProxyBind, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: HAProxyCurvesRemoved, Surface: "haproxy", Severity: "high", Priority: "hndl",
			Title:       "HAProxy curves list removes an ML-KEM hybrid group",
			Description: "A curves list entry with a removal prefix names an ML-KEM hybrid group, switching hybrid post-quantum key exchange off.",
			Sources:     []string{srcHAProxyCurves, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: HAProxyMaxBelow13, Surface: "haproxy", Severity: "high", Priority: "hndl",
			Title:       "HAProxy ssl-max-ver or no-tlsv13 rules out TLS 1.3",
			Description: "ssl-max-ver TLSv1.0/1.1/1.2, no-tlsv13 or force-tlsv1x on a bind, server or ssl-default-*-options line" + below13,
			Sources:     []string{srcHAProxyMaxVer, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: ApacheGroupsClassical, Surface: "apache", Severity: "high", Priority: "hndl",
			Title: "Apache SSLOpenSSLConfCmd Curves/Groups names no ML-KEM hybrid group",
			Description: "SSLOpenSSLConfCmd Curves (or Groups) replaces the OpenSSL default group list. A list with only classical groups leaves out X25519MLKEM768; " +
				"the groups are classically secure but quantum-vulnerable, and recorded traffic is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcApacheConfCmd, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: ApacheGroupsRemoved, Surface: "apache", Severity: "high", Priority: "hndl",
			Title:       "Apache SSLOpenSSLConfCmd Curves/Groups removes an ML-KEM hybrid group",
			Description: "A Curves or Groups entry with a removal prefix names an ML-KEM hybrid group, switching hybrid post-quantum key exchange off.",
			Sources:     []string{srcApacheConfCmd, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: ApacheNoTLS13, Surface: "apache", Severity: "high", Priority: "hndl",
			Title:       "Apache SSLProtocol leaves TLS 1.3 out",
			Description: "An SSLProtocol value whose resulting protocol set lacks TLSv1.3" + below13,
			Sources:     []string{srcApacheProto, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: CaddyCurvesClassical, Surface: "caddy", Severity: "high", Priority: "hndl",
			Title: "Caddy tls curves list names no ML-KEM hybrid group",
			Description: "The tls directive's curves subdirective (or a connection policy's curves array) replaces Go's default group list, which offers X25519MLKEM768 from Go 1.24. " +
				"A list with only classical curves turns hybrid post-quantum key exchange off; recorded traffic is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcCaddyTLS, srcCaddyJSON, srcGoTLS124, srcNISTIR8547}},
		Rule{ID: CaddyMaxBelow13, Surface: "caddy", Severity: "high", Priority: "hndl",
			Title:       "Caddy tls protocols maximum is below TLS 1.3",
			Description: "A protocols maximum (or protocol_max) of tls1.0, tls1.1 or tls1.2" + below13,
			Sources:     []string{srcCaddyTLS, srcCaddyJSON, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: EnvoyCurvesClassical, Surface: "envoy", Severity: "high", Priority: "hndl",
			Title: "Envoy tls_params.ecdh_curves names no ML-KEM hybrid group",
			Description: "ecdh_curves replaces Envoy's default curve list. A list with only classical curves (X25519, P-256, ...) leaves out X25519MLKEM768; " +
				"the curves are classically secure but quantum-vulnerable, and recorded traffic is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcEnvoyTLS, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: EnvoyCurvesRemoved, Surface: "envoy", Severity: "high", Priority: "hndl",
			Title:       "Envoy tls_params.ecdh_curves removes an ML-KEM hybrid group",
			Description: "An ecdh_curves entry with a removal prefix names an ML-KEM hybrid group, switching hybrid post-quantum key exchange off.",
			Sources:     []string{srcEnvoyTLS, srcNISTIR8547}},
		Rule{ID: EnvoyMaxBelow13, Surface: "envoy", Severity: "high", Priority: "hndl",
			Title:       "Envoy tls_maximum_protocol_version is below TLS 1.3",
			Description: "tls_maximum_protocol_version TLSv1_0, TLSv1_1 or TLSv1_2" + below13,
			Sources:     []string{srcEnvoyTLS, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: AnsibleGroupsClassical, Surface: "ansible", Severity: "high", Priority: "hndl",
			Title: "Ansible variable sets a TLS group list with no ML-KEM hybrid group",
			Description: "A playbook, role or inventory variable named like a TLS group setting (ssl_ecdh_curve, *_curves, *_tls_groups) holds only classical groups. " +
				"The template that consumes it turns hybrid post-quantum key exchange off; the groups are classically secure but quantum-vulnerable.",
			Sources: []string{srcNginxBlog, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: AnsibleGroupsRemoved, Surface: "ansible", Severity: "high", Priority: "hndl",
			Title:       "Ansible variable removes an ML-KEM hybrid TLS group",
			Description: "A TLS group variable has an entry with a removal prefix naming an ML-KEM hybrid group.",
			Sources:     []string{srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: AnsibleKexClassical, Surface: "ansible", Severity: "high", Priority: "hndl",
			Title: "Ansible variable sets SSH KexAlgorithms with no hybrid post-quantum key exchange",
			Description: "A variable named like an SSH key-exchange setting (ssh_kex, sshd_KexAlgorithms, ...) lists only classical key exchange, " +
				"leaving out mlkem768x25519-sha256 and sntrup761x25519-sha512. Recorded sessions are exposed to harvest-now-decrypt-later.",
			Sources: []string{srcDevSecSSH, srcSSH100, srcSSH99, srcNISTIR8547}},
		Rule{ID: AnsibleKexRemoved, Surface: "ansible", Severity: "high", Priority: "hndl",
			Title:       "Ansible variable removes a hybrid SSH key exchange",
			Description: "An SSH key-exchange variable with the '-' prefix removes a hybrid post-quantum key exchange from the OpenSSH defaults.",
			Sources:     []string{srcDevSecSSH, srcSSH100, srcNISTIR8547}},
	)
	_ = srcAnsibleLine
}
