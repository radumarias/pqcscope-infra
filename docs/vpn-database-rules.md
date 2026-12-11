# VPN and database rules

These are the week 5 surfaces. Rules that mean hybrid post-quantum key exchange is not negotiated are **high**/**hndl**, the same as the nginx, OpenSSH and proxy rules. A protocol ceiling below TLS 1.3 is high as well, because ML-KEM hybrid groups are defined for TLS 1.3 only.

| Rule | Severity | Triggers on |
| --- | --- | --- |
| `ipsec-ike-proposals-classical-only` | high | strongSwan `ike=` or swanctl `proposals =` (libreswan `ike=` too), where every proposal names a classical DH group (`modp*`, `ecp*`, `curve25519`, `dhNN`, ...) and none adds an ML-KEM key exchange (`ke1_mlkem768`, `mlkem*`) |
| `ipsec-ikev1-no-pq-key-exchange` | medium | `keyexchange=ikev1`, `ikev2=no` or swanctl `version = 1` |
| `openvpn-tls-groups-classical-only` | high | `tls-groups` or `ecdh-curve` with only classical groups |
| `openvpn-tls-version-max-below-tls13` | high | `tls-version-max 1.0/1.1/1.2` |
| `wireguard-peer-no-preshared-key` | medium | A `[Peer]` with a `PublicKey` and no `PresharedKey` |
| `wireguard-private-key-committed` | high | A literal 32-byte base64 `PrivateKey` in `[Interface]`. The key is never copied into the report |
| `postgresql-ssl-groups-classical-only` | high | `ssl_groups = '...'` (PostgreSQL 18) or `ssl_ecdh_curve = '...'` with only classical groups |
| `postgresql-ssl-max-protocol-below-tls13` | high | `ssl_max_protocol_version` TLSv1, TLSv1.1 or TLSv1.2 |
| `mysql-tls-version-no-tls13` | high | MySQL/MariaDB `tls_version` (or `tls-version`) without TLSv1.3 |
| `redis-tls-protocols-no-tls13` | high | Redis/Valkey `tls-protocols` without TLSv1.3 |
| `mongodb-tls-disabled-protocols-tls13` | high | `net.tls.disabledProtocols` that includes `TLS1_3` |

## Decisions and caveats

- **IPsec:** only IKE proposals are reported. ESP proposals are ignored because the IKE SA protects the CHILD_SA keys. A proposal list with no DH group named, or `default`, keeps the library defaults and is not reported. IKEv1 is medium: the tunnel works, but no post-quantum key exchange can be added (RFC 9370 is IKEv2 only).
- **WireGuard:** the protocol has no post-quantum handshake. The PresharedKey is its documented mitigation, so a peer without one is medium rather than high: the fix is operational (distribute and rotate the PSK), not a configuration value. The caveat is that the PSK has to be distributed out of band.
- **PostgreSQL:** a group setting needs `=` to count. That keeps nginx's `ssl_ecdh_curve x;`, which has the same name, from being read as PostgreSQL. PostgreSQL's own defaults (`prime256v1` before 18, `X25519:prime256v1` in 18) offer no hybrid either, but defaults are not reported, only explicit settings.
- **Files:** IPsec, OpenVPN, WireGuard, PostgreSQL and Redis configs share `.conf` with nginx, Apache and HAProxy, so every detector gates on its own keywords. `.ovpn` and `.cnf` files and `my.ini` are read too. MongoDB `disabledProtocols` is found in `mongod.conf` and in YAML files.
- Values with templates or variables are skipped.

Sources: [strongSwan proposals](https://docs.strongswan.org/docs/latest/config/proposals.html), [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370), [draft-ietf-ipsecme-ikev2-mlkem](https://datatracker.ietf.org/doc/draft-ietf-ipsecme-ikev2-mlkem/), [libreswan ipsec.conf](https://libreswan.org/man/ipsec.conf.5.html), [OpenVPN 2.6 manual](https://openvpn.net/community-resources/reference-manual-for-openvpn-2-6/), [WireGuard protocol](https://www.wireguard.com/protocol/), [PostgreSQL SSL settings](https://www.postgresql.org/docs/current/runtime-config-connection.html#RUNTIME-CONFIG-CONNECTION-SSL), [MySQL tls_version](https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_tls_version), [MariaDB tls_version](https://mariadb.com/kb/en/ssltls-system-variables/#tls_version), [Redis TLS](https://redis.io/docs/latest/operate/oss_and_stack/management/security/encryption/), [MongoDB disabledProtocols](https://www.mongodb.com/docs/manual/reference/configuration-options/#mongodb-setting-net.tls.disabledProtocols), NIST IR 8547.
