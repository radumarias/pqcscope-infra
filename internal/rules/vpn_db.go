// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

package rules

// Rule ids for the VPN and database surfaces added in week 5.
const (
	IPsecIKEClassical       = "ipsec-ike-proposals-classical-only"
	IPsecIKEv1              = "ipsec-ikev1-no-pq-key-exchange"
	OpenVPNGroupsClassical  = "openvpn-tls-groups-classical-only"
	OpenVPNMaxBelow13       = "openvpn-tls-version-max-below-tls13"
	WireGuardNoPSK          = "wireguard-peer-no-preshared-key"
	WireGuardKeyCommitted   = "wireguard-private-key-committed"
	PostgresGroupsClassical = "postgresql-ssl-groups-classical-only"
	PostgresMaxBelow13      = "postgresql-ssl-max-protocol-below-tls13"
	MySQLNoTLS13            = "mysql-tls-version-no-tls13"
	RedisNoTLS13            = "redis-tls-protocols-no-tls13"
	MongoDBNoTLS13          = "mongodb-tls-disabled-protocols-tls13"
)

const (
	srcStrongSwanProp = "https://docs.strongswan.org/docs/latest/config/proposals.html"
	srcRFC9370        = "https://www.rfc-editor.org/rfc/rfc9370"
	srcIKEMLKEM       = "https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/"
	srcLibreswanConf  = "https://libreswan.org/man/ipsec.conf.5.html"
	srcOpenVPNManual  = "https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/"
	srcWGProtocol     = "https://www.wireguard.com/protocol/"
	srcWGPaper        = "https://www.wireguard.com/papers/wireguard.pdf"
	srcPGSSL          = "https://www.postgresql.org/docs/current/runtime-config-connection.html#RUNTIME-CONFIG-CONNECTION-SSL"
	srcMySQLTLS       = "https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_tls_version"
	srcMariaDBTLS     = "https://mariadb.com/kb/en/ssltls-system-variables/#tls_version"
	srcRedisTLS       = "https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/"
	srcMongoTLS       = "https://www.mongodb.com/docs/manual/reference/configuration-options/#mongodb-setting-net.tls.disabledProtocols"
)

func init() {
	all = append(all,
		Rule{ID: IPsecIKEClassical, Surface: "ipsec", Severity: "high", Priority: "hndl",
			Title: "IPsec IKE proposals use only classical key exchange",
			Description: "Every IKE proposal (strongSwan/libreswan ike=, swanctl proposals) names a classical Diffie-Hellman group (modp*, ecp*, curve25519, dh19, ...) and none adds an ML-KEM " +
				"key exchange (RFC 9370 additional key exchange, e.g. ke1_mlkem768). The IKE SA keys are classically secure but quantum-vulnerable, so recorded tunnels are exposed to harvest-now-decrypt-later.",
			Sources: []string{srcStrongSwanProp, srcRFC9370, srcIKEMLKEM, srcNISTIR8547}},
		Rule{ID: IPsecIKEv1, Surface: "ipsec", Severity: "medium", Priority: "hndl",
			Title:       "IPsec connection uses IKEv1, which has no post-quantum key exchange",
			Description: "keyexchange=ikev1 (strongSwan), ikev2=no (libreswan) or version = 1 (swanctl) selects IKEv1. Additional ML-KEM key exchanges (RFC 9370) are defined for IKEv2 only.",
			Sources:     []string{srcRFC9370, srcStrongSwanProp, srcLibreswanConf, srcNISTIR8547}},
		Rule{ID: OpenVPNGroupsClassical, Surface: "openvpn", Severity: "high", Priority: "hndl",
			Title: "OpenVPN tls-groups (or ecdh-curve) names no ML-KEM hybrid group",
			Description: "tls-groups replaces the OpenSSL default group list (ecdh-curve pins one curve). A list with only classical groups leaves out X25519MLKEM768, so the TLS control channel " +
				"that derives the data-channel keys uses a classically secure but quantum-vulnerable key exchange.",
			Sources: []string{srcOpenVPNManual, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: OpenVPNMaxBelow13, Surface: "openvpn", Severity: "high", Priority: "hndl",
			Title:       "OpenVPN tls-version-max is below TLS 1.3",
			Description: "tls-version-max 1.0, 1.1 or 1.2" + below13,
			Sources:     []string{srcOpenVPNManual, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: WireGuardNoPSK, Surface: "wireguard", Severity: "medium", Priority: "hndl",
			Title: "WireGuard peer has no PresharedKey",
			Description: "WireGuard's handshake is Curve25519 only. The optional PresharedKey is mixed into the key derivation and is the protocol's documented post-quantum mitigation; " +
				"a peer without one is exposed to harvest-now-decrypt-later. The caveat: the PSK must itself be distributed out of band and rotated.",
			Sources: []string{srcWGProtocol, srcWGPaper, srcNISTIR8547}},
		Rule{ID: WireGuardKeyCommitted, Surface: "wireguard", Severity: "high", Priority: "inventory",
			Title:       "WireGuard PrivateKey committed in a config file",
			Description: "An [Interface] PrivateKey holds a literal key. Anyone with the repository can impersonate the endpoint and decrypt recorded traffic.",
			Sources:     []string{srcWGProtocol}},
		Rule{ID: PostgresGroupsClassical, Surface: "postgresql", Severity: "high", Priority: "hndl",
			Title: "PostgreSQL ssl_groups / ssl_ecdh_curve names no ML-KEM hybrid group",
			Description: "ssl_groups (PostgreSQL 18) or ssl_ecdh_curve sets the TLS key-exchange groups. A value with only classical groups leaves out X25519MLKEM768; " +
				"database traffic is exposed to harvest-now-decrypt-later.",
			Sources: []string{srcPGSSL, srcOpenSSLConf, srcNISTIR8547}},
		Rule{ID: PostgresMaxBelow13, Surface: "postgresql", Severity: "high", Priority: "hndl",
			Title:       "PostgreSQL ssl_max_protocol_version is below TLS 1.3",
			Description: "ssl_max_protocol_version TLSv1, TLSv1.1 or TLSv1.2" + below13,
			Sources:     []string{srcPGSSL, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: MySQLNoTLS13, Surface: "mysql", Severity: "high", Priority: "hndl",
			Title:       "MySQL/MariaDB tls_version leaves TLS 1.3 out",
			Description: "A tls_version list without TLSv1.3" + below13,
			Sources:     []string{srcMySQLTLS, srcMariaDBTLS, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: RedisNoTLS13, Surface: "redis", Severity: "high", Priority: "hndl",
			Title:       "Redis/Valkey tls-protocols leaves TLS 1.3 out",
			Description: "A tls-protocols list without TLSv1.3" + below13,
			Sources:     []string{srcRedisTLS, srcTLSMLKEM, srcNISTIR8547}},
		Rule{ID: MongoDBNoTLS13, Surface: "mongodb", Severity: "high", Priority: "hndl",
			Title:       "MongoDB net.tls.disabledProtocols disables TLS 1.3",
			Description: "disabledProtocols containing TLS1_3" + below13,
			Sources:     []string{srcMongoTLS, srcTLSMLKEM, srcNISTIR8547}},
	)
}
