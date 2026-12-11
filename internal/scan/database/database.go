// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0

// Package database finds database server TLS settings that leave hybrid
// post-quantum key exchange out: PostgreSQL ssl_groups / ssl_ecdh_curve and
// ssl_max_protocol_version, MySQL/MariaDB tls_version, Redis/Valkey
// tls-protocols and MongoDB net.tls.disabledProtocols.
package database

import (
	"strings"

	"github.com/radumarias/pqcscope-infra/internal/result"
	"github.com/radumarias/pqcscope-infra/internal/rules"
	"github.com/radumarias/pqcscope-infra/internal/scan/tlsfind"
	"github.com/radumarias/pqcscope-infra/internal/tlsgroups"
)

// Likely reports whether the contents are worth parsing.
func Likely(src []byte) bool {
	s := strings.ToLower(string(src))
	for _, k := range []string{"ssl_groups", "ssl_ecdh_curve", "ssl_max_protocol_version", "tls_version", "tls-version", "tls-protocols", "disabledprotocols"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

const (
	pgGroupFix = "Set ssl_groups = 'X25519MLKEM768:X25519:prime256v1' (PostgreSQL 18 with OpenSSL 3.5+), or remove ssl_ecdh_curve on older releases and upgrade. " +
		"Source: https://www.postgresql.org/docs/current/runtime-config-connection.html#RUNTIME-CONFIG-CONNECTION-SSL"
	pgMaxFix = "Remove ssl_max_protocol_version or set it to TLSv1.3. Source: https://www.postgresql.org/docs/current/runtime-config-connection.html#RUNTIME-CONFIG-CONNECTION-SSL"
	mysqlFix = "Include TLSv1.3, for example tls_version = TLSv1.2,TLSv1.3. Source: https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_tls_version"
	redisFix = "Include TLSv1.3, for example tls-protocols \"TLSv1.2 TLSv1.3\". Source: https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/"
	mongoFix = "Remove TLS1_3 from disabledProtocols. Source: https://www.mongodb.com/docs/manual/reference/configuration-options/#mongodb-setting-net.tls.disabledProtocols"
)

// Analyze returns the findings for one database configuration file.
func Analyze(path string, src []byte) []result.Result {
	var out []result.Result
	for _, l := range tlsfind.Lines(src, "#;") {
		low := strings.ToLower(l.Text)
		switch {
		case strings.HasPrefix(low, "ssl_groups") || strings.HasPrefix(low, "ssl_ecdh_curve"):
			// PostgreSQL syntax needs '=' here; nginx's "ssl_ecdh_curve x;" has none.
			key, value, ok := tlsfind.KeyValue(l.Text, "=")
			if !ok || strings.HasSuffix(value, ";") || tlsgroups.IsTemplate(value) {
				continue
			}
			out = append(out, tlsfind.Groups{File: path, Line: l.N, Col: l.Col, API: key, List: value,
				ClassicalRule: rules.PostgresGroupsClassical, Fix: pgGroupFix}.Check()...)
		case strings.HasPrefix(low, "ssl_max_protocol_version"):
			key, value, ok := tlsfind.KeyValue(l.Text, "=")
			if ok && tlsfind.Below13(value) {
				out = append(out, tlsfind.MaxBelow13(rules.PostgresMaxBelow13, path, l.N, l.Col, key, value, pgMaxFix))
			}
		case strings.HasPrefix(low, "tls_version") || strings.HasPrefix(low, "tls-version"):
			key, value, ok := tlsfind.KeyValue(l.Text, "=")
			if ok && lacks13(value, ",") {
				out = append(out, tlsfind.MaxBelow13(rules.MySQLNoTLS13, path, l.N, l.Col, key, value, mysqlFix))
			}
		case strings.HasPrefix(low, "tls-protocols"):
			key, value, ok := tlsfind.KeyValue(l.Text, " \t")
			if ok && lacks13(value, " ") {
				out = append(out, tlsfind.MaxBelow13(rules.RedisNoTLS13, path, l.N, l.Col, key, value, redisFix))
			}
		case strings.HasPrefix(low, "disabledprotocols"):
			key, value, ok := tlsfind.KeyValue(l.Text, ":=")
			if ok && strings.Contains(strings.ToUpper(value), "TLS1_3") {
				out = append(out, tlsfind.MaxBelow13(rules.MongoDBNoTLS13, path, l.N, l.Col, key, value, mongoFix))
			}
		}
	}
	return out
}

// lacks13 reports whether a list of TLS version names is non-empty, all
// recognised, and without TLS 1.3.
func lacks13(list, sep string) bool {
	if tlsgroups.IsTemplate(list) {
		return false
	}
	n := 0
	for _, v := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(sep+" ,", r) }) {
		u := strings.ToUpper(strings.TrimSpace(v))
		switch u {
		case "TLSV1.3":
			return false
		case "TLSV1", "TLSV1.0", "TLSV1.1", "TLSV1.2":
			n++
		default:
			return false
		}
	}
	return n > 0
}
